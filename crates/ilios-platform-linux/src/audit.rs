//! Linux audit log parsing: records, multi-record event assembly, mapping to
//! ILIOS events, and the kernel audit status query (`AUDIT_GET` over
//! `NETLINK_AUDIT`) used for precise capability probing.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use ilios_core::{
    Actor, AuthInfo, Event, EventCategory, EventSource, FileInfo, Outcome, PrivacyPolicy, ProcessInfo, ServiceInfo, Severity,
};

use crate::util::{attach_raw, user_name};

/// One `type=… msg=audit(ts:serial): …` record.
#[derive(Debug, Clone, PartialEq)]
pub struct AuditRecord {
    pub rtype: String,
    pub ts: DateTime<Utc>,
    pub serial: u64,
    /// Fields in order, with hex-encoded values already decoded.
    pub fields: Vec<(String, String)>,
    pub raw: String,
}

impl AuditRecord {
    pub fn get(&self, k: &str) -> Option<&str> {
        self.fields.iter().find(|(a, _)| a == k).map(|(_, v)| v.as_str())
    }
}

/// Fields whose unquoted value is hex-encoded by the kernel/libaudit when it
/// contains spaces, quotes or control characters.
fn may_be_hex(rtype: &str, key: &str) -> bool {
    if rtype == "EXECVE"
        && key.starts_with('a')
        && key[1..].split(['[', '_']).next().is_some_and(|n| n.chars().all(|c| c.is_ascii_digit()) && !n.is_empty())
    {
        return !key.ends_with("_len");
    }
    matches!(
        key,
        "acct"
            | "cmd"
            | "comm"
            | "cwd"
            | "data"
            | "dir"
            | "exe"
            | "file"
            | "grp"
            | "key"
            | "name"
            | "new-disk"
            | "old-disk"
            | "ocomm"
            | "path"
            | "proctitle"
            | "root_dir"
            | "vm"
            | "watch"
            | "new_group"
    ) && rtype != "SOCKADDR"
}

/// Decode an audit hex string; NUL bytes (argument separators in
/// `proctitle`) become spaces, `0x01` (multi-key separator) becomes `,`.
pub fn decode_hex(s: &str) -> Option<String> {
    if s.is_empty() || !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_lowercase()) {
        return None;
    }
    let bytes: Option<Vec<u8>> = (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect();
    let mut b = bytes?;
    while b.last() == Some(&0) {
        b.pop();
    }
    let b: Vec<u8> = b
        .into_iter()
        .map(|c| match c {
            0 => b' ',
            1 => b',',
            c => c,
        })
        .collect();
    Some(String::from_utf8_lossy(&b).to_string())
}

/// Tokenize `k=v k="v" k='v'` keeping track of quoting.
fn tokenize(s: &str) -> Vec<(String, String, bool)> {
    let mut out = Vec::new();
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        while i < b.len() && b[i] == b' ' {
            i += 1;
        }
        let ks = i;
        while i < b.len() && b[i] != b'=' && b[i] != b' ' {
            i += 1;
        }
        if i >= b.len() || b[i] != b'=' {
            continue;
        }
        let key = s[ks..i].to_string();
        i += 1;
        if i < b.len() && (b[i] == b'"' || b[i] == b'\'') {
            let q = b[i];
            let vs = i + 1;
            i = vs;
            while i < b.len() && b[i] != q {
                i += 1;
            }
            out.push((key, s[vs..i.min(b.len())].to_string(), true));
            i += 1;
        } else {
            let vs = i;
            while i < b.len() && b[i] != b' ' {
                i += 1;
            }
            out.push((key, s[vs..i].to_string(), false));
        }
    }
    out
}

/// Parse one audit log line. Enriched fields (after `\x1d`) are appended
/// with upper-case keys as written by auditd (`UID="root"`, `SYSCALL=execve`).
pub fn parse_record(line: &str) -> Option<AuditRecord> {
    let line = line.trim_end();
    let (main, enriched) = line.split_once('\u{1d}').unwrap_or((line, ""));
    // Optional "node=host " prefix.
    let main = match main.strip_prefix("node=") {
        Some(r) => r.split_once(' ').map(|x| x.1).unwrap_or(r),
        None => main,
    };
    let r = main.strip_prefix("type=")?;
    let (rtype, r) = r.split_once(' ')?;
    let r = r.strip_prefix("msg=audit(")?;
    let (stamp, body) = r.split_once("):")?;
    let (ts, serial) = stamp.split_once(':')?;
    let (secs, frac) = ts.split_once('.').unwrap_or((ts, "0"));
    let secs: i64 = secs.parse().ok()?;
    let millis: u32 = format!("{:0<3}", &frac[..frac.len().min(3)]).parse().ok()?;
    let ts = DateTime::<Utc>::from_timestamp(secs, millis * 1_000_000)?;
    let serial: u64 = serial.parse().ok()?;
    let mut fields = Vec::new();
    for (k, v, quoted) in tokenize(body.trim()) {
        if k == "msg" && quoted {
            // User-space message: "msg='op=… acct="x" res=success'".
            for (ik, iv, iq) in tokenize(&v) {
                let iv = if !iq && may_be_hex(rtype, &ik) { decode_hex(&iv).unwrap_or(iv) } else { iv };
                fields.push((ik, iv));
            }
            continue;
        }
        let v = if !quoted && may_be_hex(rtype, &k) { decode_hex(&v).unwrap_or(v) } else { v };
        fields.push((k, v));
    }
    for (k, v, _) in tokenize(enriched.trim()) {
        fields.push((k, v));
    }
    Some(AuditRecord { rtype: rtype.to_string(), ts, serial, fields, raw: line.to_string() })
}

/// All records sharing one `msg=audit(ts:serial)`.
#[derive(Debug, Clone, PartialEq)]
pub struct AuditEvent {
    pub serial: u64,
    pub ts: DateTime<Utc>,
    pub records: Vec<AuditRecord>,
}

impl AuditEvent {
    pub fn first(&self, t: &str) -> Option<&AuditRecord> {
        self.records.iter().find(|r| r.rtype == t)
    }
    pub fn all(&self, t: &str) -> impl Iterator<Item = &AuditRecord> {
        self.records.iter().filter(move |r| r.rtype == t)
    }
    pub fn has_prefix(&self, p: &str) -> Option<&AuditRecord> {
        self.records.iter().find(|r| r.rtype.starts_with(p))
    }
}

/// User-space generated record types are complete in one record (no EOE).
pub fn is_standalone(rtype: &str) -> bool {
    ["USER_", "CRED_", "ADD_", "DEL_", "GRP_", "CHGRP_", "CHUSER_", "SERVICE_", "SYSTEM_", "DAEMON_", "ACCT_", "ROLE_", "AVC_PATH"]
        .iter()
        .any(|p| rtype.starts_with(p))
        || matches!(
            rtype,
            "USYS_CONFIG"
                | "LABEL_OVERRIDE"
                | "TRUSTED_APP"
                | "SOFTWARE_UPDATE"
                | "ANOM_LOGIN_FAILURES"
                | "ANOM_ROOT_TRANS"
                | "RESP_ACCT_LOCK"
                | "RESP_ACCT_UNLOCK_TIMED"
        )
}

/// Groups records into events: kernel events end with `EOE` (or a timeout),
/// user-space records are complete on their own.
#[derive(Debug, Default)]
pub struct Assembler {
    pending: BTreeMap<u64, (Instant, Vec<AuditRecord>)>,
}

impl Assembler {
    pub fn push(&mut self, rec: AuditRecord) -> Vec<AuditEvent> {
        let mut out = Vec::new();
        if rec.rtype == "EOE" {
            if let Some((_, recs)) = self.pending.remove(&rec.serial) {
                out.push(make_event(recs));
            }
            return out;
        }
        if is_standalone(&rec.rtype) && !self.pending.contains_key(&rec.serial) {
            out.push(make_event(vec![rec]));
            return out;
        }
        self.pending.entry(rec.serial).or_insert_with(|| (Instant::now(), Vec::new())).1.push(rec);
        // Bound memory: very old incomplete events are flushed.
        while self.pending.len() > 4096 {
            if let Some((_, (_, recs))) = self.pending.pop_first() {
                out.push(make_event(recs));
            }
        }
        out
    }

    /// Records of an event that is not complete yet are held back.
    pub fn is_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Flush events without `EOE` that are older than `max_age`.
    pub fn flush_stale(&mut self, max_age: Duration) -> Vec<AuditEvent> {
        let stale: Vec<u64> = self.pending.iter().filter(|(_, (t, _))| t.elapsed() >= max_age).map(|(s, _)| *s).collect();
        stale.into_iter().filter_map(|s| self.pending.remove(&s)).map(|(_, r)| make_event(r)).collect()
    }
}

fn make_event(records: Vec<AuditRecord>) -> AuditEvent {
    let (serial, ts) = records.first().map(|r| (r.serial, r.ts)).unwrap_or((0, Utc::now()));
    AuditEvent { serial, ts, records }
}

// ---------------------------------------------------------------------------
// Mapping
// ---------------------------------------------------------------------------

const UNSET_ID: &str = "4294967295";

fn syscall_name(arch: &str, nr: &str) -> Option<&'static str> {
    let nr: u32 = nr.parse().ok()?;
    let x86_64: &[(u32, &str)] = &[
        (1, "write"),
        (2, "open"),
        (76, "truncate"),
        (77, "ftruncate"),
        (82, "rename"),
        (83, "mkdir"),
        (84, "rmdir"),
        (85, "creat"),
        (86, "link"),
        (87, "unlink"),
        (88, "symlink"),
        (90, "chmod"),
        (91, "fchmod"),
        (92, "chown"),
        (93, "fchown"),
        (94, "lchown"),
        (59, "execve"),
        (188, "setxattr"),
        (257, "openat"),
        (258, "mkdirat"),
        (260, "fchownat"),
        (263, "unlinkat"),
        (264, "renameat"),
        (265, "linkat"),
        (266, "symlinkat"),
        (268, "fchmodat"),
        (316, "renameat2"),
        (322, "execveat"),
        (437, "openat2"),
        (452, "fchmodat2"),
    ];
    let aarch64: &[(u32, &str)] = &[
        (34, "mkdirat"),
        (35, "unlinkat"),
        (36, "symlinkat"),
        (37, "linkat"),
        (38, "renameat"),
        (45, "truncate"),
        (46, "ftruncate"),
        (52, "fchmod"),
        (53, "fchmodat"),
        (54, "fchownat"),
        (55, "fchown"),
        (56, "openat"),
        (64, "write"),
        (221, "execve"),
        (276, "renameat2"),
        (281, "execveat"),
        (437, "openat2"),
        (452, "fchmodat2"),
    ];
    let table = match arch {
        "c000003e" | "x86_64" => x86_64,
        "c00000b7" | "aarch64" => aarch64,
        _ => return None,
    };
    table.iter().find(|(n, _)| *n == nr).map(|(_, s)| *s)
}

/// Syscall name of a SYSCALL record (enriched `SYSCALL=` or the number table).
pub fn record_syscall(sc: &AuditRecord) -> Option<String> {
    sc.get("SYSCALL")
        .map(str::to_string)
        .or_else(|| syscall_name(sc.get("arch").unwrap_or(""), sc.get("syscall").unwrap_or("")).map(str::to_string))
}

/// Reassemble argv from an EXECVE record (`a0..aN`, long args as `aN[i]`).
pub fn execve_argv(r: &AuditRecord) -> Vec<String> {
    let argc: usize = r.get("argc").and_then(|a| a.parse().ok()).unwrap_or(0).min(4096);
    let mut out = Vec::with_capacity(argc);
    for i in 0..argc {
        if let Some(v) = r.get(&format!("a{i}")) {
            out.push(v.to_string());
            continue;
        }
        // Split argument: a1_len=… a1[0]=… a1[1]=…
        let mut s = String::new();
        let mut j = 0;
        while let Some(v) = r.get(&format!("a{i}[{j}]")) {
            s.push_str(v);
            j += 1;
        }
        out.push(s);
    }
    out
}

fn id_user(id: Option<&str>, enriched: Option<&str>) -> Option<String> {
    let id = id.filter(|i| *i != UNSET_ID && *i != "-1")?;
    enriched.map(str::to_string).filter(|s| s != "unset").or_else(|| id.parse().ok().and_then(user_name))
}

/// Shell/interpreter names tagged as `shell_execution` candidates.
pub fn shell_kind(name: &str) -> Option<&'static str> {
    const SHELLS: &[&str] = &["sh", "bash", "dash", "zsh", "ksh", "mksh", "fish", "csh", "tcsh", "ash", "busybox"];
    const INTERP: &[&str] = &["perl", "ruby", "php", "node", "nodejs", "lua", "pwsh", "tclsh", "awk", "gawk", "osascript", "deno", "bun"];
    let base = name.rsplit('/').next().unwrap_or(name);
    if SHELLS.contains(&base) {
        return Some("shell");
    }
    if INTERP.contains(&base)
        || base.starts_with("python")
        || base.starts_with("perl5")
        || base.starts_with("php")
        || base.starts_with("ruby")
    {
        return Some("interpreter");
    }
    None
}

/// Options for the mapper.
#[derive(Debug, Clone, Copy)]
pub struct MapOptions {
    pub emit_execve: bool,
}

/// Map an assembled audit event to an ILIOS event.
pub fn to_event(ae: &AuditEvent, module: &str, privacy: &PrivacyPolicy, opts: MapOptions) -> Option<Event> {
    let primary = ae.records.first()?;
    let mut ev = Event::new(module, EventCategory::Log, "audit_record").at(ae.ts);
    let types: Vec<&str> = ae.records.iter().map(|r| r.rtype.as_str()).collect();
    ev.source = Some(EventSource {
        kind: "auditd".into(),
        name: Some("audit.log".into()),
        provider: None,
        code: Some(types.join(",")),
        record_id: Some(format!("{}:{}", ae.ts.timestamp(), ae.serial)),
    });
    ev.message = format!("audit {}", types.join("+"));
    ev.fields.insert("audit_serial".into(), ae.serial.into());
    if privacy.collect_raw {
        let raw: Vec<&str> = ae.records.iter().map(|r| r.raw.as_str()).collect();
        attach_raw(&mut ev, privacy, Some(&raw.join("\n")));
    }
    let sc = ae.first("SYSCALL");
    let key = sc.and_then(|s| s.get("key")).or_else(|| primary.get("key")).filter(|k| *k != "(null)");
    if let Some(k) = key {
        ev.fields.insert("audit_key".into(), k.into());
        ev.tags.push(format!("audit_key:{k}"));
    }
    if let Some(sc) = sc {
        ev.process = Some(process_from_syscall(sc, ae));
        ev.actor = actor_from(sc);
        if let Some(name) = record_syscall(sc) {
            ev.fields.insert("syscall".into(), name.into());
        }
        if let Some(s) = sc.get("success") {
            ev.outcome = if s == "yes" { Outcome::Success } else { Outcome::Failure };
        }
    }

    // --- process execution
    if let Some(ex) = ae.first("EXECVE") {
        if !opts.emit_execve {
            return None;
        }
        let argv = execve_argv(ex);
        let cmdline = privacy.apply_cmdline(Some(argv.join(" ")));
        let p = ev.process.get_or_insert_with(Default::default);
        p.cmdline = cmdline.clone();
        if let Some(cwd) = ae.first("CWD").and_then(|c| c.get("cwd")) {
            p.cwd = Some(cwd.to_string());
        }
        let name = p.exe.clone().or(p.name.clone()).unwrap_or_default();
        if let Some(kind) = shell_kind(&name) {
            ev.tags.push("shell_execution_candidate".into());
            ev.tags.push(kind.into());
        }
        if cmdline.is_some() {
            ev.fields.insert(
                "argv".into(),
                serde_json::json!(
                    argv.iter().map(|a| ilios_core::agent::truncate_chars(a.clone(), privacy.max_field_len)).collect::<Vec<_>>()
                ),
            );
        }
        ev.category = EventCategory::Process;
        ev.action = "process_start".into();
        ev.severity = Severity::Info;
        ev.message = format!("exec {}", cmdline.unwrap_or(name));
        return Some(ev);
    }

    // --- audit configuration
    if let Some(cc) = ae.first("CONFIG_CHANGE") {
        ev.category = EventCategory::Configuration;
        ev.action = "audit_policy_change".into();
        let op = cc.get("op").unwrap_or("");
        for k in ["op", "key", "list", "res", "audit_enabled", "old", "audit_failure", "backlog_limit"] {
            if let Some(v) = cc.get(k) {
                ev.fields.insert(k.into(), v.into());
            }
        }
        ev.outcome = if cc.get("res") == Some("0") { Outcome::Failure } else { Outcome::Success };
        ev.severity = if op == "remove_rule" || cc.get("audit_enabled") == Some("0") { Severity::High } else { Severity::Medium };
        ev.actor = ev.actor.or_else(|| actor_from(cc));
        ev.message = format!("audit configuration changed: {}", if op.is_empty() { "set" } else { op });
        return Some(ev);
    }
    if let Some(nf) = ae.first("NETFILTER_CFG") {
        ev.category = EventCategory::Network;
        ev.action = "firewall_rule_change".into();
        ev.severity = Severity::Medium;
        for k in ["table", "family", "entries", "op"] {
            if let Some(v) = nf.get(k) {
                ev.fields.insert(k.into(), v.into());
            }
        }
        ev.message = format!("netfilter table {} changed ({})", nf.get("table").unwrap_or("?"), nf.get("op").unwrap_or("?"));
        return Some(ev);
    }
    // --- MAC denials (SELinux AVC, AppArmor)
    if let Some(avc) = ae.records.iter().find(|r| r.rtype == "AVC" || r.rtype.starts_with("APPARMOR") || r.rtype == "USER_AVC") {
        let body = avc.raw.split_once("): ").map(|x| x.1).unwrap_or(&avc.raw).to_string();
        let proc_saved = ev.process.clone();
        crate::messages::kernel(&body, &mut ev);
        if ev.process.is_none() {
            ev.process = proc_saved;
        }
        if ev.action == "kernel_message" {
            ev.action = "mac_event".into();
        }
        ev.message = format!("{}: {}", avc.rtype, body.chars().take(200).collect::<String>());
        return Some(ev);
    }
    // --- anomalies
    if let Some(an) = ae.has_prefix("ANOM_") {
        match an.rtype.as_str() {
            "ANOM_ABEND" => {
                ev.category = EventCategory::Process;
                ev.action = "process_crash".into();
                ev.severity = Severity::Medium;
                ev.process = Some(ProcessInfo {
                    pid: an.get("pid").and_then(|p| p.parse().ok()),
                    name: an.get("comm").map(str::to_string),
                    exe: an.get("exe").map(str::to_string),
                    ..Default::default()
                });
                if let Some(s) = an.get("sig") {
                    ev.fields.insert("signal".into(), s.into());
                }
            }
            "ANOM_PROMISCUOUS" => {
                ev.category = EventCategory::Network;
                ev.action = "promiscuous_mode".into();
                ev.severity = Severity::High;
                for k in ["dev", "prom", "old_prom"] {
                    if let Some(v) = an.get(k) {
                        ev.fields.insert(k.into(), v.into());
                    }
                }
            }
            "ANOM_LOGIN_FAILURES" => {
                ev.category = EventCategory::Authentication;
                ev.action = "account_locked".into();
                ev.severity = Severity::High;
                ev.outcome = Outcome::Failure;
                ev.auth = Some(AuthInfo {
                    user: an.get("acct").map(str::to_string),
                    reason: Some("too many login failures".into()),
                    ..Default::default()
                });
            }
            other => {
                ev.category = EventCategory::Kernel;
                ev.action = "anomaly".into();
                ev.severity = Severity::High;
                ev.fields.insert("anomaly".into(), other.into());
            }
        }
        ev.message = format!("{} {}", an.rtype, an.get("comm").or(an.get("exe")).unwrap_or(""));
        return Some(ev);
    }
    // --- user-space records
    if is_standalone(&primary.rtype) {
        return Some(map_user_record(primary, ev, privacy));
    }
    // --- watched files
    if sc.is_some() && key.is_some() && ae.first("PATH").is_some() {
        map_file_event(ae, &mut ev);
        return Some(ev);
    }
    if let Some(l) = ae.first("LOGIN") {
        ev.category = EventCategory::Authentication;
        ev.action = "login_uid_set".into();
        for k in ["old-auid", "auid", "ses", "tty"] {
            if let Some(v) = l.get(k) {
                ev.fields.insert(k.into(), v.into());
            }
        }
        ev.actor = Some(Actor {
            user: id_user(l.get("auid"), l.get("AUID")),
            id: l.get("auid").map(str::to_string),
            session: l.get("ses").map(str::to_string),
            ..Default::default()
        });
        ev.message = format!("login uid set to {}", l.get("auid").unwrap_or("?"));
        return Some(ev);
    }
    Some(ev)
}

fn actor_from(r: &AuditRecord) -> Option<Actor> {
    let auid = r.get("auid").filter(|a| *a != UNSET_ID);
    let uid = r.get("uid");
    if auid.is_none() && uid.is_none() {
        return None;
    }
    Some(Actor {
        user: id_user(auid, r.get("AUID")).or_else(|| id_user(uid, r.get("UID"))),
        id: auid.or(uid).map(str::to_string),
        effective_id: r.get("euid").map(str::to_string),
        session: r.get("ses").filter(|s| *s != UNSET_ID).map(str::to_string),
        ..Default::default()
    })
}

fn process_from_syscall(sc: &AuditRecord, ae: &AuditEvent) -> ProcessInfo {
    let uid = sc.get("uid");
    ProcessInfo {
        pid: sc.get("pid").and_then(|p| p.parse().ok()),
        ppid: sc.get("ppid").and_then(|p| p.parse().ok()),
        name: sc.get("comm").map(str::to_string),
        exe: sc.get("exe").map(str::to_string),
        cwd: ae.first("CWD").and_then(|c| c.get("cwd")).map(str::to_string),
        user: id_user(uid, sc.get("UID")),
        elevated: sc.get("euid").map(|e| e == "0"),
        ..Default::default()
    }
}

fn map_file_event(ae: &AuditEvent, ev: &mut Event) {
    let cwd = ae.first("CWD").and_then(|c| c.get("cwd")).unwrap_or("");
    let abs = |n: &str| if n.starts_with('/') || cwd.is_empty() { n.to_string() } else { format!("{}/{}", cwd.trim_end_matches('/'), n) };
    let paths: Vec<&AuditRecord> = ae.all("PATH").collect();
    let by_type = |t: &str| paths.iter().find(|p| p.get("nametype") == Some(t)).and_then(|p| p.get("name")).map(abs);
    let syscall = ev.fields.get("syscall").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let sc = ae.first("SYSCALL");
    let target = paths
        .iter()
        .find(|p| p.get("nametype") != Some("PARENT"))
        .or(paths.first())
        .and_then(|p| p.get("name"))
        .map(abs)
        .unwrap_or_default();
    let flags = |idx: &str| sc.and_then(|s| s.get(idx)).and_then(|h| u64::from_str_radix(h, 16).ok()).unwrap_or(0);
    let (action, path, old_path) = match syscall.as_str() {
        s if s.starts_with("rename") => ("file_rename", by_type("CREATE").unwrap_or(target.clone()), by_type("DELETE")),
        s if s.contains("chmod") || s.contains("chown") || s.contains("xattr") => ("file_permission_change", target.clone(), None),
        s if s.starts_with("unlink") || s == "rmdir" => ("file_delete", by_type("DELETE").unwrap_or(target.clone()), None),
        "open" if flags("a1") & 0x243 != 0 => ("file_modify", target.clone(), None),
        "openat" if flags("a2") & 0x243 != 0 => ("file_modify", target.clone(), None),
        "creat" | "write" | "truncate" | "ftruncate" => ("file_modify", target.clone(), None),
        _ if by_type("CREATE").is_some() => ("file_create", by_type("CREATE").unwrap_or_default(), None),
        _ => ("file_access", target.clone(), None),
    };
    let mode = paths
        .iter()
        .find(|p| p.get("nametype") != Some("PARENT"))
        .and_then(|p| p.get("mode"))
        .map(|m| u32::from_str_radix(m, 8).map(crate::util::mode_str).unwrap_or_else(|_| m.to_string()));
    ev.category = EventCategory::File;
    ev.action = action.into();
    ev.severity = Severity::Low;
    ev.message = format!("{action} {path} (audit key {})", ev.fields.get("audit_key").and_then(|k| k.as_str()).unwrap_or(""));
    ev.file = Some(FileInfo { path, old_path, mode, ..Default::default() });
}

fn map_user_record(r: &AuditRecord, mut ev: Event, privacy: &PrivacyPolicy) -> Event {
    let res_ok = matches!(r.get("res"), Some("success" | "1" | "yes"));
    ev.outcome = if r.get("res").is_none() {
        Outcome::Unknown
    } else if res_ok {
        Outcome::Success
    } else {
        Outcome::Failure
    };
    ev.actor = actor_from(r);
    let exe = r.get("exe").map(str::to_string);
    ev.process = Some(ProcessInfo {
        pid: r.get("pid").and_then(|p| p.parse().ok()),
        exe: exe.clone(),
        name: exe.as_deref().map(|e| e.rsplit('/').next().unwrap_or(e).to_string()),
        ..Default::default()
    });
    let acct = r.get("acct").filter(|a| !a.is_empty() && *a != "?" && *a != "(unknown)").map(str::to_string);
    let addr = r.get("addr").filter(|a| *a != "?" && !a.is_empty()).map(str::to_string);
    let host = r.get("hostname").filter(|a| *a != "?" && !a.is_empty()).map(str::to_string);
    let service = exe.as_deref().map(|e| e.rsplit('/').next().unwrap_or(e).to_string());
    let auth = AuthInfo {
        user: acct.clone(),
        service,
        method: r.get("op").map(str::to_string),
        src_ip: addr,
        src_host: host,
        reason: (!res_ok && r.get("res").is_some()).then(|| format!("{} failed", r.get("op").unwrap_or(&r.rtype))),
        ..Default::default()
    };
    if let Some(t) = r.get("terminal") {
        ev.fields.insert("terminal".into(), t.into());
    }
    if let Some(op) = r.get("op") {
        ev.fields.insert("op".into(), op.into());
    }
    let sev_fail = if res_ok { Severity::Info } else { Severity::Low };
    let (cat, action, sev) = match r.rtype.as_str() {
        "USER_AUTH" => (EventCategory::Authentication, if res_ok { "login_success" } else { "login_failed" }, sev_fail),
        "USER_ACCT" => (EventCategory::Authentication, if res_ok { "account_check" } else { "login_failed" }, sev_fail),
        "USER_LOGIN" => (EventCategory::Authentication, if res_ok { "session_open" } else { "login_failed" }, sev_fail),
        "USER_LOGOUT" => (EventCategory::Authentication, "logout", Severity::Info),
        "USER_START" => (EventCategory::Authentication, "session_open", Severity::Info),
        "USER_END" => (EventCategory::Authentication, "session_close", Severity::Info),
        "USER_ERR" => (EventCategory::Authentication, "login_failed", Severity::Low),
        "CRED_ACQ" => (EventCategory::Authentication, "credential_acquire", Severity::Info),
        "CRED_REFR" => (EventCategory::Authentication, "credential_refresh", Severity::Info),
        "CRED_DISP" => (EventCategory::Authentication, "credential_dispose", Severity::Info),
        "USER_ROLE_CHANGE" => (EventCategory::Authentication, "privilege_escalation", Severity::Medium),
        "USER_CMD" => {
            let cmd = privacy.apply_cmdline(r.get("cmd").map(str::to_string));
            let mut a = auth.clone();
            a.command = cmd;
            a.target_user = None;
            if let Some(cwd) = r.get("cwd") {
                ev.fields.insert("cwd".into(), cwd.into());
            }
            a.user = ev.actor.as_ref().and_then(|x| x.user.clone());
            ev.auth = Some(a);
            ev.category = EventCategory::Authentication;
            ev.action = "sudo".into();
            ev.severity = Severity::Low;
            ev.message = format!("USER_CMD by {}", ev.actor.as_ref().and_then(|a| a.user.clone()).unwrap_or_default());
            return ev;
        }
        "USER_CHAUTHTOK" => (EventCategory::Account, "password_change", Severity::Low),
        "ADD_USER" => (EventCategory::Account, "user_create", if r.get("id") == Some("0") { Severity::Critical } else { Severity::Medium }),
        "DEL_USER" => (EventCategory::Account, "user_delete", Severity::Medium),
        "ADD_GROUP" => (EventCategory::Account, "group_create", Severity::Low),
        "DEL_GROUP" => (EventCategory::Account, "group_delete", Severity::Low),
        "USER_MGMT" | "GRP_MGMT" | "CHUSER_ID" | "CHGRP_ID" => {
            let op = r.get("op").unwrap_or("");
            let group = r.get("grp").map(str::to_string);
            if let Some(g) = &group {
                ev.fields.insert("group".into(), g.clone().into());
            }
            let privileged = group.as_deref().is_some_and(|g| crate::messages::PRIVILEGED_GROUPS.contains(&g));
            if op.contains("add-user-to") && op.contains("group") {
                (EventCategory::Account, "group_member_add", if privileged { Severity::High } else { Severity::Low })
            } else if op.contains("delete-user-from") && op.contains("group") {
                (EventCategory::Account, "group_member_remove", Severity::Low)
            } else if op.contains("password") {
                (EventCategory::Account, "password_change", Severity::Low)
            } else if r.rtype.starts_with("GRP") || r.rtype == "CHGRP_ID" {
                (EventCategory::Account, "group_modify", Severity::Low)
            } else {
                (EventCategory::Account, "user_modify", Severity::Low)
            }
        }
        "SERVICE_START" | "SERVICE_STOP" => {
            let unit = r.get("unit").unwrap_or("").to_string();
            let start = r.rtype == "SERVICE_START";
            let action = match (start, res_ok) {
                (_, false) => "service_failed",
                (true, true) => "service_start",
                (false, true) => "service_stop",
            };
            ev.category = EventCategory::Service;
            ev.action = action.into();
            ev.severity = if res_ok { Severity::Info } else { Severity::Medium };
            ev.message = format!("{action} {unit}");
            let name = if unit.contains('.') { unit } else { format!("{unit}.service") };
            ev.service = Some(ServiceInfo {
                name,
                state: Some(
                    if !res_ok {
                        "failed"
                    } else if start {
                        "running"
                    } else {
                        "stopped"
                    }
                    .into(),
                ),
                ..Default::default()
            });
            return ev;
        }
        t if t.starts_with("DAEMON_") => {
            ev.category = EventCategory::Configuration;
            ev.action = format!("audit_daemon_{}", t.trim_start_matches("DAEMON_").to_lowercase());
            ev.severity = if matches!(t, "DAEMON_END" | "DAEMON_ABORT") { Severity::Medium } else { Severity::Info };
            ev.message = format!("auditd {}", t.trim_start_matches("DAEMON_").to_lowercase());
            return ev;
        }
        "USYS_CONFIG" => (EventCategory::Configuration, "config_change", Severity::Low),
        _ => (EventCategory::Log, "audit_record", Severity::Info),
    };
    if r.rtype == "ADD_USER" && r.get("id") == Some("0") {
        ev.tags.push("uid0_account".into());
    }
    if cat == EventCategory::Account {
        if let Some(a) = &acct {
            ev.fields.insert("target_user".into(), a.clone().into());
        }
        if let Some(id) = r.get("id") {
            ev.fields.insert("id".into(), id.into());
        }
    }
    ev.category = cat;
    ev.action = action.into();
    ev.severity = sev;
    ev.message =
        format!("{} {} acct={} res={}", r.rtype, r.get("op").unwrap_or(""), acct.as_deref().unwrap_or("?"), r.get("res").unwrap_or("?"));
    ev.auth = Some(auth);
    ev
}

// ---------------------------------------------------------------------------
// Kernel audit status (NETLINK_AUDIT / AUDIT_GET)
// ---------------------------------------------------------------------------

/// Subset of `struct audit_status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AuditStatus {
    pub enabled: u32,
    pub failure: u32,
    pub pid: u32,
    pub rate_limit: u32,
    pub backlog_limit: u32,
    pub lost: u32,
    pub backlog: u32,
}

const NETLINK_AUDIT: i32 = 9;
const AUDIT_GET: u16 = 1000;

/// Query the kernel audit status. Errors carry a human-readable reason.
pub fn audit_status() -> Result<AuditStatus, String> {
    // SAFETY: plain socket(2) call; the fd is wrapped in OwnedFd immediately.
    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, NETLINK_AUDIT) };
    if fd < 0 {
        let e = std::io::Error::last_os_error();
        return Err(match e.raw_os_error() {
            Some(libc::EPROTONOSUPPORT) | Some(libc::EAFNOSUPPORT) => "kernel built without audit support (CONFIG_AUDIT)".into(),
            _ => format!("cannot open NETLINK_AUDIT socket: {e}"),
        });
    }
    // SAFETY: fd is a freshly created, owned descriptor.
    let fd = unsafe { <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(fd) };
    let raw = std::os::fd::AsRawFd::as_raw_fd(&fd);
    let tv = libc::timeval { tv_sec: 1, tv_usec: 0 };
    // SAFETY: valid fd, pointer to a timeval of the right size.
    unsafe {
        libc::setsockopt(
            raw,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as u32,
        )
    };
    let mut req = [0u8; 16];
    req[0..4].copy_from_slice(&16u32.to_ne_bytes());
    req[4..6].copy_from_slice(&AUDIT_GET.to_ne_bytes());
    req[6..8].copy_from_slice(&((libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16).to_ne_bytes());
    req[8..12].copy_from_slice(&1u32.to_ne_bytes());
    // SAFETY: zeroed sockaddr_nl addresses the kernel (pid 0).
    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as u16;
    // SAFETY: valid fd, buffer and address of correct sizes.
    let n = unsafe {
        libc::sendto(
            raw,
            req.as_ptr() as *const libc::c_void,
            req.len(),
            0,
            &addr as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_nl>() as u32,
        )
    };
    if n < 0 {
        return Err(format!("AUDIT_GET send failed: {}", std::io::Error::last_os_error()));
    }
    let mut buf = [0u8; 8192];
    for _ in 0..4 {
        // SAFETY: buffer is valid for buf.len() bytes.
        let n = unsafe { libc::recv(raw, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n < 0 {
            return Err(format!("AUDIT_GET receive failed: {}", std::io::Error::last_os_error()));
        }
        match parse_audit_reply(&buf[..n as usize]) {
            Some(Ok(s)) => return Ok(s),
            Some(Err(errno)) => {
                return Err(match errno {
                    libc::EPERM if crate::util::euid() == 0 => "AUDIT_GET denied although running as root: the kernel only allows audit control from the initial PID/user namespace (WSL2 distributions and containers run in their own namespace), so auditd cannot run here".into(),
                    libc::EPERM => "AUDIT_GET denied: needs root / CAP_AUDIT_CONTROL".into(),
                    libc::ECONNREFUSED => "audit is not available in this (container) namespace".into(),
                    e => format!("AUDIT_GET failed: {}", std::io::Error::from_raw_os_error(e)),
                });
            }
            None => continue,
        }
    }
    Err("no AUDIT_GET reply".into())
}

/// Parse a netlink reply: `Some(Ok(status))`, `Some(Err(errno))` or `None`
/// (just an ACK).
pub fn parse_audit_reply(buf: &[u8]) -> Option<Result<AuditStatus, i32>> {
    let mut off = 0;
    while off + 16 <= buf.len() {
        let len = u32::from_ne_bytes(buf[off..off + 4].try_into().ok()?) as usize;
        let ty = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().ok()?);
        if len < 16 || off + len > buf.len() {
            return None;
        }
        let payload = &buf[off + 16..off + len];
        if ty == libc::NLMSG_ERROR as u16 && payload.len() >= 4 {
            let err = i32::from_ne_bytes(payload[0..4].try_into().ok()?);
            if err != 0 {
                return Some(Err(-err));
            }
        } else if ty == AUDIT_GET && payload.len() >= 32 {
            let u = |i: usize| u32::from_ne_bytes(payload[i * 4..i * 4 + 4].try_into().unwrap_or([0; 4]));
            return Some(Ok(AuditStatus {
                enabled: u(1),
                failure: u(2),
                pid: u(3),
                rate_limit: u(4),
                backlog_limit: u(5),
                lost: u(6),
                backlog: u(7),
            }));
        }
        off += (len + 3) & !3;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXEC: &str = r#"type=SYSCALL msg=audit(1765979531.412:8812): arch=c000003e syscall=59 success=yes exit=0 a0=5581f2b0 a1=5581f2c0 a2=5581f2d0 a3=0 items=2 ppid=4012 pid=4120 auid=1000 uid=1000 gid=1000 euid=0 suid=0 fsuid=0 egid=1000 sgid=1000 fsgid=1000 tty=pts1 ses=3 comm="sudo" exe="/usr/bin/sudo" subj=unconfined key="exec"
type=EXECVE msg=audit(1765979531.412:8812): argc=4 a0="sudo" a1="sh" a2="-c" a3=6563686F20226869207468657265223B206964
type=CWD msg=audit(1765979531.412:8812): cwd="/home/alice"
type=PATH msg=audit(1765979531.412:8812): item=0 name="/usr/bin/sudo" inode=1234 dev=08:01 mode=0104755 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0
type=PATH msg=audit(1765979531.412:8812): item=1 name="/lib64/ld-linux-x86-64.so.2" inode=99 dev=08:01 mode=0100755 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0
type=PROCTITLE msg=audit(1765979531.412:8812): proctitle=7375646F007368002D6300
type=EOE msg=audit(1765979531.412:8812): "#;

    fn assemble(text: &str) -> Vec<AuditEvent> {
        let mut a = Assembler::default();
        let mut out = Vec::new();
        for l in text.lines() {
            if let Some(r) = parse_record(l) {
                out.extend(a.push(r));
            }
        }
        out.extend(a.flush_stale(Duration::ZERO));
        out
    }

    #[test]
    fn hex_decoding() {
        assert_eq!(decode_hex("7375646F007368002D6300").as_deref(), Some("sudo sh -c"));
        assert_eq!(decode_hex("abc"), None);
        assert_eq!(decode_hex("ZZ"), None);
        assert_eq!(decode_hex("6b657931016b657932").as_deref(), None, "lower-case is not audit hex");
        assert_eq!(decode_hex("6B657931016B657932").as_deref(), Some("key1,key2"));
    }

    #[test]
    fn execve_event_with_hex_argument() {
        let evs = assemble(EXEC);
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].records.len(), 6);
        let ev = to_event(&evs[0], "linux.auditd", &PrivacyPolicy::default(), MapOptions { emit_execve: true }).unwrap();
        assert_eq!((ev.category, ev.action.as_str()), (EventCategory::Process, "process_start"));
        let p = ev.process.as_ref().unwrap();
        assert_eq!(p.cmdline.as_deref(), Some("sudo sh -c echo \"hi there\"; id"));
        assert_eq!(p.pid, Some(4120));
        assert_eq!(p.ppid, Some(4012));
        assert_eq!(p.exe.as_deref(), Some("/usr/bin/sudo"));
        assert_eq!(p.cwd.as_deref(), Some("/home/alice"));
        assert_eq!(p.elevated, Some(true));
        assert_eq!(ev.fields["audit_key"], "exec");
        assert_eq!(ev.fields["syscall"], "execve");
        assert_eq!(ev.fields["argv"][3], "echo \"hi there\"; id");
        assert_eq!(ev.actor.as_ref().unwrap().id.as_deref(), Some("1000"));
        assert_eq!(ev.actor.as_ref().unwrap().session.as_deref(), Some("3"));
        assert_eq!(ev.source.as_ref().unwrap().record_id.as_deref(), Some("1765979531:8812"));
        assert!(to_event(&evs[0], "m", &PrivacyPolicy::default(), MapOptions { emit_execve: false }).is_none());
        let p = PrivacyPolicy { collect_cmdline: false, ..Default::default() };
        let ev = to_event(&evs[0], "m", &p, MapOptions { emit_execve: true }).unwrap();
        assert!(ev.process.as_ref().unwrap().cmdline.is_none());
        assert!(!ev.fields.contains_key("argv"));
    }

    #[test]
    fn split_long_argument_and_shell_tag() {
        let text = "type=SYSCALL msg=audit(1.0:5): arch=c000003e syscall=59 success=yes exit=0 ppid=1 pid=2 auid=0 uid=0 euid=0 ses=1 comm=\"bash\" exe=\"/usr/bin/bash\" key=(null)\n\
type=EXECVE msg=audit(1.0:5): argc=3 a0=\"bash\" a1=\"-c\" a2_len=6 a2[0]=616263 a2[1]=\"def\"\n\
type=EOE msg=audit(1.0:5): ";
        let evs = assemble(text);
        let ev = to_event(&evs[0], "m", &PrivacyPolicy::default(), MapOptions { emit_execve: true }).unwrap();
        assert_eq!(ev.process.as_ref().unwrap().cmdline.as_deref(), Some("bash -c abcdef"));
        assert!(ev.tags.contains(&"shell_execution_candidate".to_string()));
        assert!(!ev.fields.contains_key("audit_key"), "(null) key ignored");
    }

    #[test]
    fn user_space_authentication_records() {
        let text = r#"type=USER_AUTH msg=audit(1765979600.101:9001): pid=5120 uid=0 auid=4294967295 ses=4294967295 subj=unconfined msg='op=PAM:authentication grantors=? acct="alice" exe="/usr/sbin/sshd" hostname=203.0.113.9 addr=203.0.113.9 terminal=ssh res=failed'UID="root" AUID="unset"
type=USER_LOGIN msg=audit(1765979610.200:9010): pid=5130 uid=0 auid=1000 ses=7 subj=unconfined msg='op=login id=1000 exe="/usr/sbin/sshd" hostname=? addr=2001:db8::5 terminal=/dev/pts/2 res=success'
type=USER_AUTH msg=audit(1765979620.1:9020): pid=1 uid=1000 auid=1000 ses=7 msg='op=PAM:authentication grantors=? acct=6261642075736572 exe="/usr/bin/su" hostname=? addr=? terminal=pts/2 res=failed'
type=USER_CMD msg=audit(1765979630.1:9030): pid=7 uid=1000 auid=1000 ses=7 msg='cwd="/home/alice" cmd=6C73202D6C61202F726F6F74 exe="/usr/bin/sudo" terminal=pts/2 res=success'"#;
        let evs = assemble(text);
        assert_eq!(evs.len(), 4);
        let p = PrivacyPolicy::default();
        let o = MapOptions { emit_execve: true };
        let e = to_event(&evs[0], "m", &p, o).unwrap();
        assert_eq!((e.category, e.action.as_str(), e.outcome), (EventCategory::Authentication, "login_failed", Outcome::Failure));
        let a = e.auth.as_ref().unwrap();
        assert_eq!(a.user.as_deref(), Some("alice"));
        assert_eq!(a.src_ip.as_deref(), Some("203.0.113.9"));
        assert_eq!(a.service.as_deref(), Some("sshd"));
        let e = to_event(&evs[1], "m", &p, o).unwrap();
        assert_eq!(e.action, "session_open");
        assert_eq!(e.auth.as_ref().unwrap().src_ip.as_deref(), Some("2001:db8::5"));
        let e = to_event(&evs[2], "m", &p, o).unwrap();
        assert_eq!(e.auth.as_ref().unwrap().user.as_deref(), Some("bad user"), "hex-encoded acct");
        let e = to_event(&evs[3], "m", &p, o).unwrap();
        assert_eq!(e.action, "sudo");
        assert_eq!(e.auth.as_ref().unwrap().command.as_deref(), Some("ls -la /root"));
        assert_eq!(e.fields["cwd"], "/home/alice");
    }

    #[test]
    fn account_records() {
        let text = r#"type=ADD_USER msg=audit(1765979700.1:9100): pid=900 uid=0 auid=1000 ses=7 msg='op=add-user id=1001 exe="/usr/sbin/useradd" hostname=? addr=? terminal=pts/2 res=success'
type=ADD_USER msg=audit(1765979700.2:9101): pid=901 uid=0 auid=1000 ses=7 msg='op=add-user acct="toor" id=0 exe="/usr/sbin/useradd" hostname=? addr=? terminal=pts/2 res=success'
type=USER_MGMT msg=audit(1765979700.3:9102): pid=902 uid=0 auid=1000 ses=7 msg='op=add-user-to-group grp="sudo" acct="bob" exe="/usr/sbin/usermod" hostname=? addr=? terminal=pts/2 res=success'
type=DEL_USER msg=audit(1765979700.4:9103): pid=903 uid=0 auid=1000 ses=7 msg='op=delete-user acct="bob" exe="/usr/sbin/userdel" hostname=? addr=? terminal=pts/2 res=success'
type=DEL_GROUP msg=audit(1765979700.5:9104): pid=903 uid=0 auid=1000 ses=7 msg='op=delete-group acct="bob" exe="/usr/sbin/userdel" hostname=? addr=? terminal=pts/2 res=success'"#;
        let evs = assemble(text);
        let p = PrivacyPolicy::default();
        let o = MapOptions { emit_execve: true };
        let acts: Vec<String> = evs.iter().map(|e| to_event(e, "m", &p, o).unwrap().action).collect();
        assert_eq!(acts, vec!["user_create", "user_create", "group_member_add", "user_delete", "group_delete"]);
        let e = to_event(&evs[1], "m", &p, o).unwrap();
        assert_eq!(e.severity, Severity::Critical);
        let e = to_event(&evs[2], "m", &p, o).unwrap();
        assert_eq!(e.severity, Severity::High);
        assert_eq!(e.fields["group"], "sudo");
        assert_eq!(e.actor.as_ref().unwrap().id.as_deref(), Some("1000"));
    }

    #[test]
    fn config_netfilter_mac_anomaly_service() {
        let text = r#"type=CONFIG_CHANGE msg=audit(1765979800.1:9200): auid=1000 ses=7 subj=unconfined op=remove_rule key="exec" list=4 res=1
type=SYSCALL msg=audit(1765979800.1:9200): arch=c000003e syscall=44 success=yes exit=1084 a0=3 ppid=1 pid=77 auid=1000 uid=0 euid=0 ses=7 comm="auditctl" exe="/usr/sbin/auditctl" key=(null)
type=EOE msg=audit(1765979800.1:9200):
type=NETFILTER_CFG msg=audit(1765979801.1:9201): table=filter family=2 entries=4 op=xt_replace pid=88 subj=unconfined comm="iptables"
type=AVC msg=audit(1765979802.1:9202): apparmor="DENIED" operation="open" class="file" profile="/usr/sbin/cupsd" name="/etc/shadow" pid=812 comm="cupsd" requested_mask="r" denied_mask="r" fsuid=0 ouid=0
type=ANOM_ABEND msg=audit(1765979803.1:9203): auid=1000 uid=1000 gid=1000 ses=7 subj=unconfined pid=4711 comm="crashy" exe="/tmp/crashy" sig=11 res=1
type=SERVICE_START msg=audit(1765979804.1:9204): pid=1 uid=0 auid=4294967295 ses=4294967295 subj=unconfined msg='unit=ilios-fail comm="systemd" exe="/usr/lib/systemd/systemd" hostname=? addr=? terminal=? res=failed'
type=DAEMON_END msg=audit(1765979805.1:9205): op=terminate auid=0 uid=0 ses=4294967295 pid=1 res=success"#;
        let evs = assemble(text);
        let p = PrivacyPolicy::default();
        let o = MapOptions { emit_execve: true };
        let m: Vec<Event> = evs.iter().map(|e| to_event(e, "m", &p, o).unwrap()).collect();
        let summary: Vec<(EventCategory, &str)> = m.iter().map(|e| (e.category, e.action.as_str())).collect();
        assert!(summary.contains(&(EventCategory::Configuration, "audit_policy_change")));
        assert!(summary.contains(&(EventCategory::Network, "firewall_rule_change")));
        assert!(summary.contains(&(EventCategory::Kernel, "mac_denial")));
        assert!(summary.contains(&(EventCategory::Process, "process_crash")));
        assert!(summary.contains(&(EventCategory::Service, "service_failed")));
        assert!(summary.contains(&(EventCategory::Configuration, "audit_daemon_end")));
        let cc = m.iter().find(|e| e.action == "audit_policy_change").unwrap();
        assert_eq!(cc.severity, Severity::High);
        assert_eq!(cc.fields["key"], "exec");
        let svc = m.iter().find(|e| e.action == "service_failed").unwrap();
        assert_eq!(svc.service.as_ref().unwrap().name, "ilios-fail.service");
    }

    #[test]
    fn watched_file_records() {
        let text = r#"type=SYSCALL msg=audit(1765979900.1:9300): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=7ffd a2=241 a3=1b6 items=2 ppid=10 pid=11 auid=1000 uid=0 euid=0 ses=7 comm="vi" exe="/usr/bin/vim.basic" key="identity"
type=CWD msg=audit(1765979900.1:9300): cwd="/etc"
type=PATH msg=audit(1765979900.1:9300): item=0 name="/etc/" inode=2 dev=08:01 mode=040755 ouid=0 ogid=0 rdev=00:00 nametype=PARENT
type=PATH msg=audit(1765979900.1:9300): item=1 name="passwd" inode=3 dev=08:01 mode=0100644 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL
type=PROCTITLE msg=audit(1765979900.1:9300): proctitle=7669002F6574632F706173737764
type=EOE msg=audit(1765979900.1:9300):
type=SYSCALL msg=audit(1765979901.1:9301): arch=c000003e syscall=82 success=yes exit=0 items=4 ppid=10 pid=12 auid=1000 uid=0 euid=0 ses=7 comm="mv" exe="/usr/bin/mv" key="identity"
type=PATH msg=audit(1765979901.1:9301): item=0 name="/etc/" nametype=PARENT
type=PATH msg=audit(1765979901.1:9301): item=1 name="/etc/" nametype=PARENT
type=PATH msg=audit(1765979901.1:9301): item=2 name="/etc/group-" nametype=DELETE
type=PATH msg=audit(1765979901.1:9301): item=3 name="/etc/group" nametype=CREATE
type=EOE msg=audit(1765979901.1:9301): "#;
        let evs = assemble(text);
        let p = PrivacyPolicy::default();
        let o = MapOptions { emit_execve: true };
        let e = to_event(&evs[0], "m", &p, o).unwrap();
        assert_eq!((e.category, e.action.as_str()), (EventCategory::File, "file_modify"));
        assert_eq!(e.file.as_ref().unwrap().path, "/etc/passwd");
        assert_eq!(e.file.as_ref().unwrap().mode.as_deref(), Some("0644"));
        assert!(e.tags.contains(&"audit_key:identity".to_string()));
        let e = to_event(&evs[1], "m", &p, o).unwrap();
        assert_eq!(e.action, "file_rename");
        assert_eq!(e.file.as_ref().unwrap().old_path.as_deref(), Some("/etc/group-"));
        assert_eq!(e.file.as_ref().unwrap().path, "/etc/group");
    }

    #[test]
    fn enriched_and_node_prefix() {
        let r = parse_record("node=web1 type=SYSCALL msg=audit(1700000000.5:1): arch=c000003e syscall=59 uid=0 key=\"x\"\u{1d}ARCH=x86_64 SYSCALL=execve UID=\"root\"").unwrap();
        assert_eq!(r.rtype, "SYSCALL");
        assert_eq!(r.get("SYSCALL"), Some("execve"));
        assert_eq!(r.get("UID"), Some("root"));
        assert_eq!(r.ts.timestamp_subsec_millis(), 500);
        assert!(parse_record("not an audit line").is_none());
    }

    /// Lines captured from /var/log/audit/audit.log on WSL2 (auditd 4.1.2,
    /// enriched format) when auditd failed to enable kernel auditing.
    #[test]
    fn real_wsl_daemon_records() {
        let text = "type=DAEMON_START msg=audit(1797516890.320:3780): op=start ver=4.1.2 format=enriched kernel=6.18.58.1-microsoft-standard-WSL2 auid=4294967295 pid=40290 uid=0 ses=4294967295 subj=kernel res=success\u{1d}AUID=\"unset\" UID=\"root\"\n\
type=DAEMON_ABORT msg=audit(1797516890.320:3781): op=set-enable auid=4294967295 pid=40290 uid=0 ses=4294967295 subj=kernel res=failed\u{1d}AUID=\"unset\" UID=\"root\"\n";
        let evs = assemble(text);
        assert_eq!(evs.len(), 2);
        let p = PrivacyPolicy::default();
        let m: Vec<Event> = evs.iter().map(|e| to_event(e, "m", &p, MapOptions { emit_execve: false }).unwrap()).collect();
        assert_eq!(m[0].action, "audit_daemon_start");
        assert_eq!((m[1].action.as_str(), m[1].severity), ("audit_daemon_abort", Severity::Medium));
        assert_eq!(evs[1].records[0].get("UID"), Some("root"));
        assert_eq!(evs[1].records[0].get("res"), Some("failed"));
    }

    #[test]
    fn netlink_reply_parsing() {
        let mut msg = vec![0u8; 16 + 40];
        msg[0..4].copy_from_slice(&56u32.to_ne_bytes());
        msg[4..6].copy_from_slice(&AUDIT_GET.to_ne_bytes());
        let fields = [1u32, 1, 1, 4242, 0, 8192, 3, 0, 0, 0];
        for (i, f) in fields.iter().enumerate() {
            msg[16 + i * 4..20 + i * 4].copy_from_slice(&f.to_ne_bytes());
        }
        let s = parse_audit_reply(&msg).unwrap().unwrap();
        assert_eq!((s.enabled, s.pid, s.backlog_limit, s.lost), (1, 4242, 8192, 3));
        let mut err = vec![0u8; 16 + 20];
        err[0..4].copy_from_slice(&36u32.to_ne_bytes());
        err[4..6].copy_from_slice(&(libc::NLMSG_ERROR as u16).to_ne_bytes());
        err[16..20].copy_from_slice(&(-libc::EPERM).to_ne_bytes());
        assert_eq!(parse_audit_reply(&err), Some(Err(libc::EPERM)));
    }
}
