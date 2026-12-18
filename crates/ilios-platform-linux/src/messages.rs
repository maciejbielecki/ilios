//! Shared message normalizers.
//!
//! [`normalize`] turns a [`LogRecord`] (from journald or a syslog file) into
//! an [`Event`]. It recognises sshd, sudo, su, login and PAM records
//! (`authentication`), systemd unit lifecycle (`service`), cron/anacron/atd
//! runs (`scheduled_task`), package managers (`inventory`), polkit/pkexec,
//! systemd-logind sessions, the shadow-utils account tools (`account`) and
//! kernel records (`kernel` / `network` for netfilter LOG lines). Anything
//! else becomes `category = log`, `action = log_record` with a
//! priority-derived severity.
//!
//! ## Record ownership ("domains")
//!
//! To keep the default configuration free of duplicates every record belongs
//! to exactly one domain, decided by its syslog identifier/transport
//! ([`domain`]):
//!
//! | domain | identifiers | authoritative module |
//! |--------|-------------|----------------------|
//! | `auth`   | sshd, sshd-session, sshd-auth, sudo, su, login, unix_chkpwd | `linux.auth` |
//! | `cron`   | CRON, cron, crond, anacron, atd | `linux.cron` (`task_run`) |
//! | `kernel` | `_TRANSPORT=kernel` / ident `kernel` | `linux.kernel` |
//! | `general`| everything else | `linux.journald` (or `linux.syslog` without a journal) |

use std::net::IpAddr;

use ilios_core::{
    Actor, AuthInfo, Event, EventCategory, EventSource, FileInfo, NetworkInfo, Outcome, PrivacyPolicy, ProcessInfo, ServiceInfo, Severity,
};

use crate::record::LogRecord;
use crate::util::attach_raw;

/// Record ownership domain, see the module docs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Domain {
    Auth,
    Cron,
    Kernel,
    General,
}

impl Domain {
    pub fn as_str(self) -> &'static str {
        match self {
            Domain::Auth => "auth",
            Domain::Cron => "cron",
            Domain::Kernel => "kernel",
            Domain::General => "general",
        }
    }
    pub fn parse(s: &str) -> Option<Domain> {
        match s {
            "auth" => Some(Domain::Auth),
            "cron" => Some(Domain::Cron),
            "kernel" => Some(Domain::Kernel),
            "general" => Some(Domain::General),
            _ => None,
        }
    }
}

/// Identifiers owned by `linux.auth`.
pub const AUTH_IDENTS: &[&str] = &["sshd", "sshd-session", "sshd-auth", "sudo", "su", "login", "unix_chkpwd"];
/// Identifiers owned by `linux.cron`.
pub const CRON_IDENTS: &[&str] = &["CRON", "cron", "crond", "anacron", "atd"];

/// Domain of a record.
pub fn domain(rec: &LogRecord) -> Domain {
    if rec.transport.as_deref() == Some("kernel") || rec.ident == "kernel" {
        Domain::Kernel
    } else if AUTH_IDENTS.contains(&rec.ident.as_str()) {
        Domain::Auth
    } else if CRON_IDENTS.contains(&rec.ident.as_str()) {
        Domain::Cron
    } else {
        Domain::General
    }
}

/// syslog priority → severity.
pub fn severity_from_priority(p: Option<u8>) -> Severity {
    match p {
        Some(0) => Severity::Critical,
        Some(1 | 2) => Severity::High,
        Some(3) => Severity::Medium,
        Some(4) => Severity::Low,
        _ => Severity::Info,
    }
}

fn some_nonempty(s: &str) -> Option<String> {
    let s = s.trim();
    if s.is_empty() { None } else { Some(s.to_string()) }
}

/// Normalize a record into an event for `module`, honouring `privacy`.
pub fn normalize(rec: &LogRecord, module: &str, privacy: &PrivacyPolicy) -> Event {
    let mut ev = Event::new(module, EventCategory::Log, "log_record");
    if let Some(ts) = rec.ts {
        ev.ts = ts;
    }
    ev.message = rec.message.clone();
    ev.severity = severity_from_priority(rec.priority);
    ev.source = Some(EventSource {
        kind: rec.source_kind.to_string(),
        name: rec.source_name.clone(),
        provider: some_nonempty(&rec.ident),
        code: rec.message_id.clone(),
        record_id: rec.record_id.clone(),
    });
    ev.process = Some(ProcessInfo {
        pid: rec.pid,
        name: rec.comm.clone().or_else(|| some_nonempty(&rec.ident)),
        exe: rec.exe.clone(),
        ..Default::default()
    });
    if let Some(p) = rec.priority {
        ev.fields.insert("priority".into(), p.into());
    }
    if let Some(f) = rec.facility {
        ev.fields.insert("facility".into(), f.into());
    }
    if let Some(u) = &rec.unit {
        ev.fields.insert("unit".into(), u.clone().into());
    }
    if let Some(t) = &rec.transport {
        ev.fields.insert("transport".into(), t.clone().into());
    }
    if let Some(uid) = rec.uid {
        ev.fields.insert("uid".into(), uid.into());
    }
    attach_raw(&mut ev, privacy, rec.raw.as_deref());

    let msg = rec.message.trim();
    let handled = match rec.ident.as_str() {
        "sshd" | "sshd-session" | "sshd-auth" => sshd(msg, &mut ev),
        "sudo" => sudo(msg, &mut ev, privacy),
        "su" => su(msg, &mut ev),
        "login" => login(msg, &mut ev),
        "systemd" | "init" => systemd_unit(rec, msg, &mut ev),
        "CRON" | "cron" | "crond" | "anacron" | "atd" => cron(msg, &mut ev, privacy),
        "pkexec" => pkexec(msg, &mut ev, privacy),
        "polkitd" | "polkit" | "polkit-agent-helper-1" => polkit(msg, &mut ev),
        "systemd-logind" => logind(msg, &mut ev),
        "useradd" | "userdel" | "usermod" | "groupadd" | "groupdel" | "groupmod" | "passwd" | "chage" | "gpasswd" | "chpasswd" | "chsh"
        | "chfn" | "newusers" | "adduser" | "deluser" => account_tool(&rec.ident, msg, &mut ev),
        "dnf" | "yum" | "zypper" | "PackageKit" | "packagekitd" | "tdnf" => package_manager(msg, &mut ev),
        _ => false,
    };
    let handled = handled || pam(msg, &mut ev);
    if !handled && domain(rec) == Domain::Kernel {
        kernel(msg, &mut ev);
    }
    ev
}

fn set_auth(ev: &mut Event, action: &str, outcome: Outcome, severity: Severity, auth: AuthInfo) {
    ev.category = EventCategory::Authentication;
    ev.action = action.to_string();
    ev.outcome = outcome;
    ev.severity = severity;
    if let Some(u) = &auth.user
        && ev.actor.is_none()
    {
        ev.actor = Some(Actor { user: Some(u.clone()), ..Default::default() });
    }
    ev.auth = Some(auth);
}

// ---------------------------------------------------------------------------
// sshd
// ---------------------------------------------------------------------------

fn looks_like_host(s: &str) -> bool {
    if s.parse::<IpAddr>().is_ok() {
        return true;
    }
    // Scoped IPv6 (fe80::1%eth0) or a resolved host name (UseDNS yes).
    let base = s.split('%').next().unwrap_or(s);
    if base.parse::<IpAddr>().is_ok() {
        return true;
    }
    !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == ':') && s.contains('.')
}

/// `<ip> port <port><rest>`
fn ip_port(s: &str) -> Option<(String, u16, &str)> {
    let (ip, rest) = s.split_once(' ')?;
    let rest = rest.strip_prefix("port ")?;
    let end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
    let port = rest[..end].parse().ok()?;
    if !looks_like_host(ip) {
        return None;
    }
    Some((ip.to_string(), port, &rest[end..]))
}

/// `<user> from <ip> port <port><rest>`; the right-most valid " from " wins so
/// that user names containing " from " are kept intact.
fn user_from_ip_port(s: &str) -> Option<(String, String, u16, &str)> {
    for (idx, _) in s.rmatch_indices(" from ") {
        if let Some((ip, port, rest)) = ip_port(&s[idx + 6..]) {
            return Some((s[..idx].to_string(), ip, port, rest));
        }
    }
    None
}

/// `<user> <ip> port <port><rest>`
fn user_ip_port(s: &str) -> Option<(String, String, u16, &str)> {
    for (idx, _) in s.rmatch_indices(' ') {
        if let Some((ip, port, rest)) = ip_port(&s[idx + 1..]) {
            return Some((s[..idx].to_string(), ip, port, rest));
        }
    }
    None
}

fn ssh_method(m: &str) -> String {
    m.split('/').next().unwrap_or(m).to_string()
}

fn sshd(msg: &str, ev: &mut Event) -> bool {
    let auth = |user: Option<String>, ip: Option<String>, port: Option<u16>| AuthInfo {
        user,
        service: Some("sshd".into()),
        src_ip: ip,
        src_port: port,
        ..Default::default()
    };
    if let Some(r) = msg.strip_prefix("Accepted ") {
        let Some((method, r)) = r.split_once(" for ") else { return false };
        let Some((user, ip, port, tail)) = user_from_ip_port(r) else { return false };
        let mut a = auth(some_nonempty(&user), Some(ip), Some(port));
        a.method = Some(ssh_method(method));
        if method.contains('/') {
            ev.fields.insert("method_detail".into(), method.into());
        }
        // "ssh2: ED25519 SHA256:abc"
        if let Some((_, key)) = tail.split_once(": ") {
            let mut k = key.split_whitespace();
            if let (Some(t), Some(fp)) = (k.next(), k.next()) {
                ev.fields.insert("key_type".into(), t.into());
                ev.fields.insert("key_fingerprint".into(), fp.into());
            }
        }
        let sev = if user == "root" { Severity::Low } else { Severity::Info };
        set_auth(ev, "login_success", Outcome::Success, sev, a);
        return true;
    }
    if let Some(r) = msg.strip_prefix("Failed ") {
        let Some((method, r)) = r.split_once(" for ") else { return false };
        let (invalid, r) = match r.strip_prefix("invalid user ") {
            Some(r) => (true, r),
            None => (false, r),
        };
        let Some((user, ip, port, _)) = user_from_ip_port(r) else { return false };
        let mut a = auth(some_nonempty(&user), Some(ip), Some(port));
        a.method = Some(ssh_method(method));
        a.reason = Some(if invalid { "invalid user".into() } else { format!("{} rejected", ssh_method(method)) });
        ev.fields.insert("invalid_user".into(), invalid.into());
        set_auth(ev, "login_failed", Outcome::Failure, Severity::Low, a);
        return true;
    }
    if let Some(r) = msg.strip_prefix("Invalid user ") {
        let Some((user, ip, port, _)) = user_from_ip_port(r) else { return false };
        let mut a = auth(some_nonempty(&user), Some(ip), Some(port));
        a.reason = Some("invalid user".into());
        ev.fields.insert("invalid_user".into(), true.into());
        ev.fields.insert("sshd_event".into(), "invalid_user".into());
        set_auth(ev, "login_failed", Outcome::Failure, Severity::Low, a);
        return true;
    }
    if let Some(r) = msg.strip_prefix("error: maximum authentication attempts exceeded for ") {
        let r = r.strip_prefix("invalid user ").unwrap_or(r);
        let Some((user, ip, port, _)) = user_from_ip_port(r) else { return false };
        let mut a = auth(some_nonempty(&user), Some(ip), Some(port));
        a.reason = Some("maximum authentication attempts exceeded".into());
        ev.tags.push("too_many_failures".into());
        set_auth(ev, "login_failed", Outcome::Failure, Severity::Medium, a);
        return true;
    }
    if let Some(r) = msg.strip_prefix("PAM ")
        && let Some((n, rest)) = r.split_once(" more authentication failure")
        && let Ok(n) = n.parse::<u32>()
    {
        let kv = parse_kv(rest.split_once(';').map(|x| x.1).unwrap_or(""));
        let get = |k: &str| kv.iter().find(|(a, _)| a == k).and_then(|(_, v)| some_nonempty(v));
        let mut a = auth(get("user"), get("rhost"), None);
        a.reason = Some(format!("{} more authentication failures", n));
        ev.fields.insert("failure_count".into(), (n + 1).into());
        ev.tags.push("too_many_failures".into());
        set_auth(ev, "login_failed", Outcome::Failure, Severity::Medium, a);
        return true;
    }
    if let Some(r) = msg.strip_prefix("Disconnected from user ") {
        let Some((user, ip, port, _)) = user_ip_port(r) else { return false };
        set_auth(ev, "logout", Outcome::Success, Severity::Info, auth(some_nonempty(&user), Some(ip), Some(port)));
        return true;
    }
    // Pre-authentication disconnects.
    for (prefix, reason) in [
        ("Connection closed by authenticating user ", "closed during authentication"),
        ("Connection closed by invalid user ", "closed during authentication (invalid user)"),
        ("Disconnected from authenticating user ", "disconnected during authentication"),
        ("Disconnected from invalid user ", "disconnected during authentication (invalid user)"),
        ("Connection reset by authenticating user ", "reset during authentication"),
        ("Disconnecting authenticating user ", "disconnecting during authentication"),
        ("Disconnecting invalid user ", "disconnecting during authentication (invalid user)"),
    ] {
        if let Some(r) = msg.strip_prefix(prefix) {
            let Some((user, ip, port, tail)) = user_ip_port(r) else { return false };
            let mut a = auth(some_nonempty(&user), Some(ip), Some(port));
            let tail = tail.trim_start_matches(':').trim().trim_end_matches("[preauth]").trim();
            let too_many = tail.contains("Too many authentication failures");
            a.reason = Some(if tail.is_empty() { reason.to_string() } else { format!("{reason}: {tail}") });
            ev.fields.insert("preauth".into(), true.into());
            if too_many {
                ev.tags.push("too_many_failures".into());
            }
            let sev = if too_many { Severity::Medium } else { Severity::Info };
            set_auth(ev, "disconnect", Outcome::Unknown, sev, a);
            return true;
        }
    }
    for prefix in ["Connection closed by ", "Connection reset by ", "Received disconnect from ", "Disconnected from "] {
        if let Some(r) = msg.strip_prefix(prefix)
            && let Some((ip, port, tail)) = ip_port(r)
        {
            let mut a = auth(None, Some(ip), Some(port));
            let tail = tail.trim_start_matches(':').trim();
            a.reason = some_nonempty(tail);
            if tail.contains("[preauth]") {
                ev.fields.insert("preauth".into(), true.into());
            }
            set_auth(ev, "disconnect", Outcome::Unknown, Severity::Info, a);
            return true;
        }
    }
    if let Some(r) = msg.strip_prefix("User ")
        && let Some((user, rest)) = r.split_once(" from ")
        && let Some((ip, reason)) = rest.split_once(" not allowed because ")
    {
        let mut a = auth(some_nonempty(user), Some(ip.to_string()), None);
        a.reason = Some(format!("not allowed because {reason}"));
        set_auth(ev, "login_failed", Outcome::Failure, Severity::Low, a);
        return true;
    }
    if let Some(r) = msg.strip_prefix("ROOT LOGIN REFUSED FROM ") {
        let ip = r.split_whitespace().next().map(str::to_string);
        let mut a = auth(Some("root".into()), ip, None);
        a.reason = Some("root login refused".into());
        set_auth(ev, "login_failed", Outcome::Failure, Severity::Medium, a);
        return true;
    }
    false
}

// ---------------------------------------------------------------------------
// sudo / su / login / PAM
// ---------------------------------------------------------------------------

fn sudo(msg: &str, ev: &mut Event, privacy: &PrivacyPolicy) -> bool {
    if msg.starts_with("pam_") {
        return false;
    }
    let Some((user, rest)) = msg.split_once(" : ") else { return false };
    let user = user.trim();
    if user.is_empty() || user.contains(' ') {
        return false;
    }
    let (rest, command) = match rest.find("COMMAND=") {
        Some(i) => (&rest[..i], Some(rest[i + 8..].trim().to_string())),
        None => (rest, None),
    };
    let mut status = None;
    let mut a = AuthInfo { user: Some(user.to_string()), service: Some("sudo".into()), method: Some("sudo".into()), ..Default::default() };
    for seg in rest.split(" ; ").map(str::trim).filter(|s| !s.is_empty()) {
        match seg.split_once('=') {
            Some(("TTY", v)) => {
                ev.fields.insert("tty".into(), v.into());
            }
            Some(("PWD", v)) => {
                ev.fields.insert("cwd".into(), v.into());
            }
            Some(("USER", v)) => a.target_user = Some(v.to_string()),
            Some(("GROUP", v)) => {
                ev.fields.insert("target_group".into(), v.into());
            }
            Some(("ENV", v)) => {
                ev.fields.insert("env".into(), v.into());
            }
            Some(_) => {}
            None => status = Some(seg.trim_end_matches(';').trim().to_string()),
        }
    }
    if command.is_none() && status.is_none() {
        return false;
    }
    let cmd = privacy.apply_cmdline(command.clone());
    let redacted = command.is_some() && cmd.is_none();
    a.command = cmd.clone();
    let target = a.target_user.clone().unwrap_or_else(|| "root".into());
    let (outcome, sev, reason) = match status.as_deref() {
        None => (Outcome::Success, if target == "root" { Severity::Low } else { Severity::Info }, None),
        Some(s) if s.contains("NOT in sudoers") => (Outcome::Failure, Severity::High, Some(s.to_string())),
        Some(s) if s.contains("incorrect password attempt") => (Outcome::Failure, Severity::Medium, Some(s.to_string())),
        Some(s) if s.contains("command not allowed") || s.contains("not allowed to execute") => {
            (Outcome::Failure, Severity::Medium, Some(s.to_string()))
        }
        Some(s) => (Outcome::Failure, Severity::Low, Some(s.to_string())),
    };
    if let Some(r) = &reason {
        if r.contains("NOT in sudoers") {
            ev.tags.push("not_in_sudoers".into());
        }
        a.reason = Some(r.clone());
    }
    ev.message = match (&reason, &cmd) {
        (Some(r), Some(c)) => format!("sudo: {user} → {target}: {r}: {c}"),
        (Some(r), None) => format!("sudo: {user} → {target}: {r}"),
        (None, Some(c)) => format!("sudo: {user} → {target}: {c}"),
        (None, None) => format!("sudo: {user} → {target}"),
    };
    if redacted {
        ev.raw = None;
    }
    set_auth(ev, "sudo", outcome, sev, a);
    true
}

fn su(msg: &str, ev: &mut Event) -> bool {
    // util-linux: "(to root) alice on pts/0", "FAILED SU (to root) alice on pts/0"
    let (failed, r) = match msg.strip_prefix("FAILED SU ") {
        Some(r) => (true, r),
        None => (false, msg),
    };
    let parsed = if let Some(r) = r.strip_prefix("(to ") {
        r.split_once(") ").map(|(target, rest)| {
            let (user, tty) = rest.split_once(" on ").unwrap_or((rest, ""));
            (target.to_string(), user.to_string(), tty.to_string(), failed)
        })
    } else if let Some(r) = msg.strip_prefix("+ ").or_else(|| msg.strip_prefix("- ")) {
        // shadow su: "+ pts/0 alice:root" / "- pts/0 alice:root"
        let ok = msg.starts_with('+');
        r.split_once(' ').and_then(|(tty, users)| users.split_once(':').map(|(u, t)| (t.to_string(), u.to_string(), tty.to_string(), !ok)))
    } else {
        None
    };
    let Some((target, user, tty, failed)) = parsed else { return false };
    let a = AuthInfo {
        user: some_nonempty(&user),
        service: Some("su".into()),
        method: Some("password".into()),
        target_user: Some(target.clone()),
        reason: failed.then(|| "authentication failure".to_string()),
        ..Default::default()
    };
    if !tty.is_empty() {
        ev.fields.insert("tty".into(), tty.into());
    }
    let to_root = target == "root";
    let action = if to_root {
        "privilege_escalation"
    } else if failed {
        "login_failed"
    } else {
        "login_success"
    };
    let (outcome, sev) = match (failed, to_root) {
        (true, true) => (Outcome::Failure, Severity::Medium),
        (true, false) => (Outcome::Failure, Severity::Low),
        (false, true) => (Outcome::Success, Severity::Low),
        (false, false) => (Outcome::Success, Severity::Info),
    };
    set_auth(ev, action, outcome, sev, a);
    true
}

fn login(msg: &str, ev: &mut Event) -> bool {
    let base =
        |user: Option<String>| AuthInfo { user, service: Some("login".into()), method: Some("password".into()), ..Default::default() };
    if let Some(tty) = msg.strip_prefix("ROOT LOGIN ON ") {
        ev.fields.insert("tty".into(), tty.trim().into());
        set_auth(ev, "login_success", Outcome::Success, Severity::Low, base(Some("root".into())));
        return true;
    }
    if let Some(r) = msg.strip_prefix("LOGIN ON ")
        && let Some((tty, user)) = r.split_once(" BY ")
    {
        ev.fields.insert("tty".into(), tty.trim().into());
        set_auth(ev, "login_success", Outcome::Success, Severity::Info, base(some_nonempty(user)));
        return true;
    }
    let failed = msg.starts_with("FAILED LOGIN");
    let too_many = msg.starts_with("TOO MANY LOGIN TRIES");
    if failed || too_many {
        // FAILED LOGIN (1) on '/dev/tty1' FOR 'alice', Authentication failure
        let user = msg.split_once(" FOR ").map(|(_, r)| {
            let r = r.trim_start_matches('\'');
            r.split(['\'', ',']).next().unwrap_or("").to_string()
        });
        let tty = msg.split_once(" on '").and_then(|(_, r)| r.split_once('\'')).map(|(t, _)| t.to_string());
        if let Some(t) = tty {
            ev.fields.insert("tty".into(), t.into());
        }
        let mut a = base(user.and_then(|u| some_nonempty(&u)));
        a.reason = Some(msg.rsplit_once(", ").map(|(_, r)| r.to_string()).unwrap_or_else(|| "login failed".into()));
        if too_many {
            ev.tags.push("too_many_failures".into());
        }
        set_auth(ev, "login_failed", Outcome::Failure, if too_many { Severity::Medium } else { Severity::Low }, a);
        return true;
    }
    false
}

/// `pam_xxx(service:type): text`
fn pam(msg: &str, ev: &mut Event) -> bool {
    let Some(r) = msg.strip_prefix("pam_") else { return false };
    let Some((module, r)) = r.split_once('(') else { return false };
    let Some((svc_type, text)) = r.split_once("): ") else { return false };
    let (service, ptype) = svc_type.split_once(':').unwrap_or((svc_type, ""));
    ev.fields.insert("pam_module".into(), format!("pam_{module}").into());
    ev.fields.insert("pam_service".into(), service.into());
    let user_uid = |s: &str| -> (Option<String>, Option<String>) {
        // "alice(uid=1000)" or "alice"
        let s = s.trim();
        match s.split_once("(uid=") {
            Some((u, id)) => (some_nonempty(u), Some(id.trim_end_matches(')').to_string())),
            None => (some_nonempty(s), None),
        }
    };
    let base = |user: Option<String>| AuthInfo { user, service: Some(service.to_string()), ..Default::default() };
    if let Some(r) = text.strip_prefix("session opened for user ") {
        let (target, by) = r.split_once(" by ").unwrap_or((r, ""));
        let (user, uid) = user_uid(target);
        let (by_user, by_uid) = user_uid(by);
        let mut a = base(user);
        a.target_user = a.user.clone();
        ev.actor = Some(Actor { user: by_user, id: by_uid, effective_id: uid, ..Default::default() });
        set_auth(ev, "session_open", Outcome::Success, Severity::Info, a);
        return true;
    }
    if let Some(r) = text.strip_prefix("session closed for user ") {
        let (user, _) = user_uid(r);
        set_auth(ev, "session_close", Outcome::Success, Severity::Info, base(user));
        return true;
    }
    if let Some(r) = text.strip_prefix("authentication failure;") {
        let kv = parse_kv(r);
        let get = |k: &str| kv.iter().find(|(a, _)| a == k).and_then(|(_, v)| some_nonempty(v));
        let mut a = base(get("user"));
        a.src_ip = get("rhost");
        a.reason = Some("authentication failure".into());
        if let Some(t) = get("tty") {
            ev.fields.insert("tty".into(), t.into());
        }
        if let Some(l) = get("logname") {
            ev.actor = Some(Actor { user: Some(l), id: get("uid"), effective_id: get("euid"), ..Default::default() });
        }
        ev.fields.insert("layer".into(), "pam".into());
        set_auth(ev, "auth_failure", Outcome::Failure, Severity::Low, a);
        return true;
    }
    if let Some(r) = text.strip_prefix("password changed for ") {
        ev.category = EventCategory::Account;
        ev.action = "password_change".into();
        ev.outcome = Outcome::Success;
        ev.severity = Severity::Low;
        ev.auth = Some(base(some_nonempty(r)));
        return true;
    }
    if text.contains("account temporarily locked") || text.contains("Account locked due to") {
        let user = text.split_once("for user ").map(|(_, r)| r.split_whitespace().next().unwrap_or("").to_string());
        let mut a = base(user.and_then(|u| some_nonempty(&u)));
        a.reason = Some(text.to_string());
        set_auth(ev, "account_locked", Outcome::Failure, Severity::Medium, a);
        return true;
    }
    if ptype == "auth" && text.starts_with("check pass; user unknown") {
        let mut a = base(None);
        a.reason = Some("user unknown".into());
        set_auth(ev, "auth_failure", Outcome::Failure, Severity::Low, a);
        return true;
    }
    false
}

// ---------------------------------------------------------------------------
// systemd unit lifecycle
// ---------------------------------------------------------------------------

const UNIT_SUFFIXES: &[&str] =
    &[".service", ".socket", ".timer", ".path", ".mount", ".automount", ".swap", ".target", ".scope", ".slice", ".device"];
const SERVICE_LIKE: &[&str] = &[".service", ".socket", ".timer", ".path"];

fn is_unit(s: &str) -> bool {
    !s.contains(' ') && UNIT_SUFFIXES.iter().any(|x| s.ends_with(x) && s.len() > x.len())
}

/// Unit name from "foo.service - Description." or "foo.service."
fn unit_from_text(r: &str) -> Option<String> {
    let r = r.trim_end_matches('.');
    let first = r.split(" - ").next().unwrap_or(r).trim();
    let first = first.trim_end_matches('.');
    is_unit(first).then(|| first.to_string())
}

fn systemd_unit(rec: &LogRecord, msg: &str, ev: &mut Event) -> bool {
    let (action, unit, state, extra): (&str, Option<String>, &str, Option<String>) = if let Some(r) = msg.strip_prefix("Started ") {
        ("service_start", unit_from_text(r), "running", None)
    } else if let Some(r) = msg.strip_prefix("Stopped ") {
        ("service_stop", unit_from_text(r), "stopped", None)
    } else if let Some(r) = msg.strip_prefix("Finished ") {
        ("service_stop", unit_from_text(r), "stopped", Some("finished".to_string()))
    } else if let Some(r) = msg.strip_prefix("Failed to start ") {
        ("service_failed", unit_from_text(r), "failed", None)
    } else if let Some((u, rest)) = msg.split_once(": ")
        && is_unit(u)
    {
        if let Some(res) = rest.strip_prefix("Failed with result '") {
            ("service_failed", Some(u.to_string()), "failed", Some(res.trim_end_matches("'.").to_string()))
        } else {
            // Other per-unit messages stay generic log records but carry the unit.
            ev.fields.insert("subject_unit".into(), u.into());
            if let Some(x) = rest.strip_prefix("Main process exited, ") {
                ev.fields.insert("exit".into(), x.trim_end_matches('.').into());
            }
            return false;
        }
    } else {
        return false;
    };
    let Some(unit) = rec.subject_unit.clone().or(unit) else { return false };
    if !SERVICE_LIKE.iter().any(|s| unit.ends_with(s)) {
        ev.fields.insert("subject_unit".into(), unit.into());
        return false;
    }
    ev.category = EventCategory::Service;
    ev.action = action.into();
    ev.outcome = if action == "service_failed" { Outcome::Failure } else { Outcome::Success };
    ev.severity = if action == "service_failed" { Severity::Medium } else { Severity::Info };
    if let Some(x) = extra {
        if action == "service_failed" {
            ev.fields.insert("result".into(), x.into());
        } else {
            ev.fields.insert("lifecycle".into(), x.into());
        }
    }
    ev.service = Some(ServiceInfo { name: unit, state: Some(state.into()), ..Default::default() });
    true
}

// ---------------------------------------------------------------------------
// cron / anacron / atd
// ---------------------------------------------------------------------------

fn cron(msg: &str, ev: &mut Event, privacy: &PrivacyPolicy) -> bool {
    let set = |ev: &mut Event, user: Option<String>, name: Option<String>, command: Option<String>, kind: &str| {
        ev.category = EventCategory::ScheduledTask;
        ev.action = "task_run".into();
        ev.outcome = Outcome::Success;
        ev.severity = Severity::Info;
        ev.fields.insert("task_type".into(), kind.into());
        if let Some(u) = &user {
            ev.fields.insert("run_as".into(), u.clone().into());
            ev.actor = Some(Actor { user: Some(u.clone()), ..Default::default() });
        }
        if let Some(n) = name {
            ev.fields.insert("task_name".into(), n.into());
        }
        let redacted = command.is_some();
        let cmd = privacy.apply_cmdline(command);
        if let Some(c) = &cmd {
            ev.fields.insert("command".into(), c.clone().into());
        }
        if redacted && cmd.is_none() {
            ev.raw = None;
        }
        ev.message = match (&user, &cmd) {
            (Some(u), Some(c)) => format!("cron job run as {u}: {c}"),
            (Some(u), None) => format!("cron job run as {u}"),
            _ => ev.message.clone(),
        };
    };
    // "(root) CMD (command)"
    if let Some(r) = msg.strip_prefix('(')
        && let Some((user, rest)) = r.split_once(") ")
        && let Some(cmd) = rest.strip_prefix("CMD (")
    {
        let cmd = cmd.strip_suffix(')').unwrap_or(cmd).trim().to_string();
        set(ev, some_nonempty(user), None, Some(cmd), "cron");
        return true;
    }
    // anacron: "Job `cron.daily' started"
    if let Some(r) = msg.strip_prefix("Job `")
        && let Some((name, rest)) = r.split_once('\'')
        && rest.trim() == "started"
    {
        let m = ev.message.clone();
        set(ev, Some("root".into()), Some(name.to_string()), None, "anacron");
        ev.message = m;
        return true;
    }
    // atd: "Starting job 3 (a0000301a2b3c4) for user 'alice' (1000)"
    if let Some(r) = msg.strip_prefix("Starting job ") {
        let job = r.split_whitespace().next().unwrap_or("").to_string();
        let user = r.split_once("for user '").and_then(|(_, u)| u.split_once('\'')).map(|(u, _)| u.to_string());
        let m = ev.message.clone();
        set(ev, user, Some(format!("at job {job}")), None, "at_job");
        ev.message = m;
        return true;
    }
    false
}

// ---------------------------------------------------------------------------
// pkexec / polkit / logind
// ---------------------------------------------------------------------------

fn bracket_fields(s: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(start) = rest.find('[') {
        let after = &rest[start + 1..];
        let Some((k, v)) = after.split_once('=') else { break };
        if k.contains(' ') || k.contains(']') {
            rest = after;
            continue;
        }
        // COMMAND is the last field and may contain ']'.
        let end = if k == "COMMAND" { v.rfind(']').unwrap_or(v.len()) } else { v.find(']').unwrap_or(v.len()) };
        out.push((k.to_string(), v[..end].to_string()));
        rest = &v[end.min(v.len())..];
    }
    out
}

fn pkexec(msg: &str, ev: &mut Event, privacy: &PrivacyPolicy) -> bool {
    let Some((user, rest)) = msg.split_once(": ") else { return false };
    let ok = rest.starts_with("Executing command");
    let failed = rest.starts_with("Error executing command");
    if !ok && !failed {
        return false;
    }
    let f = bracket_fields(rest);
    let get = |k: &str| f.iter().find(|(a, _)| a == k).map(|(_, v)| v.clone());
    let command = get("COMMAND");
    let cmd = privacy.apply_cmdline(command.clone());
    if command.is_some() && cmd.is_none() {
        ev.raw = None;
    }
    if let Some(t) = get("TTY") {
        ev.fields.insert("tty".into(), t.into());
    }
    if let Some(c) = get("CWD") {
        ev.fields.insert("cwd".into(), c.into());
    }
    let target = get("USER").unwrap_or_else(|| "root".into());
    let reason = failed.then(|| rest.split(" [").next().unwrap_or(rest).to_string());
    ev.message = format!(
        "pkexec: {user} → {target}{}{}",
        reason.as_deref().map(|r| format!(": {r}")).unwrap_or_default(),
        cmd.as_deref().map(|c| format!(": {c}")).unwrap_or_default()
    );
    let a = AuthInfo {
        user: some_nonempty(user),
        service: Some("pkexec".into()),
        method: Some("polkit".into()),
        target_user: Some(target),
        command: cmd,
        reason,
        ..Default::default()
    };
    let (o, s) = if ok { (Outcome::Success, Severity::Low) } else { (Outcome::Failure, Severity::Medium) };
    set_auth(ev, "privilege_escalation", o, s, a);
    true
}

fn polkit(msg: &str, ev: &mut Event) -> bool {
    if !msg.starts_with("Operator of ") {
        return false;
    }
    let ok = msg.contains("successfully authenticated");
    let failed = msg.contains("FAILED to authenticate");
    if !ok && !failed {
        return false;
    }
    let as_user = msg.split_once("authenticated as unix-user:").map(|(_, r)| r.split_whitespace().next().unwrap_or("").to_string());
    let owner = msg.rsplit_once("(owned by unix-user:").map(|(_, r)| r.trim_end_matches(')').to_string());
    let action = msg.split_once("for action ").map(|(_, r)| r.split_whitespace().next().unwrap_or("").to_string());
    if let Some(a) = &action {
        ev.fields.insert("polkit_action".into(), a.clone().into());
    }
    let a = AuthInfo {
        user: owner.and_then(|o| some_nonempty(&o)),
        service: Some("polkit".into()),
        method: Some("polkit".into()),
        target_user: as_user.and_then(|u| some_nonempty(&u)),
        reason: failed.then(|| "polkit authentication failed".to_string()),
        ..Default::default()
    };
    let (o, s) = if ok { (Outcome::Success, Severity::Low) } else { (Outcome::Failure, Severity::Medium) };
    set_auth(ev, "privilege_escalation", o, s, a);
    true
}

fn unquote(s: &str) -> &str {
    s.trim().trim_end_matches('.').trim_matches('\'').trim_matches('"')
}

fn logind(msg: &str, ev: &mut Event) -> bool {
    let auth = |user: Option<String>| AuthInfo { user, service: Some("systemd-logind".into()), ..Default::default() };
    if let Some(r) = msg.strip_prefix("New session ")
        && let Some((id, rest)) = r.split_once(" of user ")
    {
        let user = rest.split(" with ").next().unwrap_or(rest);
        ev.fields.insert("session_id".into(), unquote(id).into());
        if let Some((_, t)) = rest.split_once(" and type ") {
            ev.fields.insert("session_type".into(), unquote(t).into());
        }
        let u = some_nonempty(unquote(user));
        ev.actor = Some(Actor { user: u.clone(), session: Some(unquote(id).to_string()), ..Default::default() });
        set_auth(ev, "session_open", Outcome::Success, Severity::Info, auth(u));
        return true;
    }
    if let Some(r) = msg.strip_prefix("Session ")
        && let Some((id, _)) = r.split_once(" logged out")
    {
        ev.fields.insert("session_id".into(), unquote(id).into());
        ev.actor = Some(Actor { session: Some(unquote(id).to_string()), ..Default::default() });
        set_auth(ev, "logout", Outcome::Success, Severity::Info, auth(None));
        return true;
    }
    if let Some(r) = msg.strip_prefix("Removed session ") {
        ev.fields.insert("session_id".into(), unquote(r).into());
        ev.actor = Some(Actor { session: Some(unquote(r).to_string()), ..Default::default() });
        set_auth(ev, "session_close", Outcome::Success, Severity::Info, auth(None));
        return true;
    }
    false
}

// ---------------------------------------------------------------------------
// shadow-utils account management
// ---------------------------------------------------------------------------

/// Groups whose membership grants administrative power.
pub const PRIVILEGED_GROUPS: &[&str] =
    &["root", "sudo", "wheel", "admin", "adm", "docker", "lxd", "disk", "shadow", "libvirt", "kvm", "systemd-journal"];

/// Extract `'x'` quoted tokens in order.
fn quoted(s: &str) -> Vec<String> {
    s.split('\'').skip(1).step_by(2).map(str::to_string).collect()
}

fn kv_comma(s: &str) -> Vec<(String, String)> {
    s.split(", ").filter_map(|p| p.split_once('=').map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))).collect()
}

fn account_tool(tool: &str, msg: &str, ev: &mut Event) -> bool {
    let set = |ev: &mut Event, action: &str, sev: Severity, outcome: Outcome, user: Option<String>, group: Option<String>| {
        ev.category = EventCategory::Account;
        ev.action = action.into();
        ev.severity = sev;
        ev.outcome = outcome;
        ev.fields.insert("tool".into(), tool.into());
        if let Some(u) = user {
            ev.fields.insert("target_user".into(), u.clone().into());
            ev.auth = Some(AuthInfo { user: Some(u), ..Default::default() });
        }
        if let Some(g) = group {
            ev.fields.insert("group".into(), g.into());
        }
    };
    let priv_group = |g: &str| PRIVILEGED_GROUPS.contains(&g);
    if let Some(r) = msg.strip_prefix("new user: ") {
        let kv = kv_comma(r);
        let get = |k: &str| kv.iter().find(|(a, _)| a == k).map(|(_, v)| v.clone());
        let uid = get("UID");
        let sev = if uid.as_deref() == Some("0") { Severity::Critical } else { Severity::Medium };
        for k in ["UID", "GID", "home", "shell", "from"] {
            if let Some(v) = get(k) {
                ev.fields.insert(k.to_lowercase(), v.into());
            }
        }
        if sev == Severity::Critical {
            ev.tags.push("uid0_account".into());
        }
        set(ev, "user_create", sev, Outcome::Success, get("name"), None);
        return true;
    }
    if let Some(r) = msg.strip_prefix("new group: ") {
        let kv = kv_comma(r);
        let name = kv.iter().find(|(a, _)| a == "name").map(|(_, v)| v.clone());
        if let Some(gid) = kv.iter().find(|(a, _)| a == "GID") {
            ev.fields.insert("gid".into(), gid.1.clone().into());
        }
        set(ev, "group_create", Severity::Low, Outcome::Success, None, name);
        return true;
    }
    if msg.starts_with("failed adding user") {
        let q = quoted(msg);
        set(ev, "user_create", Severity::Low, Outcome::Failure, q.first().cloned(), None);
        return true;
    }
    if msg.starts_with("delete user '") {
        let q = quoted(msg);
        set(ev, "user_delete", Severity::Medium, Outcome::Success, q.first().cloned(), None);
        return true;
    }
    if (msg.starts_with("removed group '") && msg.contains(" owned by ")) || (msg.starts_with("group '") && msg.ends_with("' removed")) {
        let q = quoted(msg);
        set(ev, "group_delete", Severity::Low, Outcome::Success, None, q.first().cloned());
        return true;
    }
    if msg.starts_with("add '") && msg.contains("' to group '") {
        let q = quoted(msg);
        let g = q.get(1).cloned().unwrap_or_default();
        let sev = if priv_group(&g) { Severity::High } else { Severity::Low };
        set(ev, "group_member_add", sev, Outcome::Success, q.first().cloned(), Some(g));
        return true;
    }
    if msg.starts_with("delete '") && msg.contains("' from group '") {
        let q = quoted(msg);
        set(ev, "group_member_remove", Severity::Low, Outcome::Success, q.first().cloned(), q.get(1).cloned());
        return true;
    }
    // gpasswd: "user bob added by root to group sudo"
    if let Some(r) = msg.strip_prefix("user ")
        && let Some((user, rest)) = r.split_once(' ')
    {
        let words: Vec<&str> = rest.split_whitespace().collect();
        let group = words.last().map(|g| g.to_string());
        if let ["added", "by", by, "to", "group", _] = words.as_slice() {
            let sev = if group.as_deref().is_some_and(priv_group) { Severity::High } else { Severity::Low };
            ev.actor = Some(Actor { user: Some(by.to_string()), ..Default::default() });
            set(ev, "group_member_add", sev, Outcome::Success, Some(user.to_string()), group);
            return true;
        }
        if let ["removed", "by", by, "from", "group", _] = words.as_slice() {
            ev.actor = Some(Actor { user: Some(by.to_string()), ..Default::default() });
            set(ev, "group_member_remove", Severity::Low, Outcome::Success, Some(user.to_string()), group);
            return true;
        }
    }
    if let Some(r) = msg.strip_prefix("change user '") {
        let q = quoted(msg);
        let user = q.first().cloned();
        let what = r.split_once("' ").map(|(_, w)| w).unwrap_or("");
        let attr = what.split_whitespace().next().unwrap_or("").to_string();
        let mut sev = Severity::Low;
        if attr == "UID" && q.get(2).map(String::as_str) == Some("0") {
            sev = Severity::Critical;
            ev.tags.push("uid0_account".into());
        }
        ev.fields.insert("attribute".into(), attr.into());
        if let (Some(o), Some(n)) = (q.get(1), q.get(2)) {
            ev.fields.insert("old_value".into(), o.clone().into());
            ev.fields.insert("new_value".into(), n.clone().into());
        }
        set(ev, "user_modify", sev, Outcome::Success, user, None);
        return true;
    }
    if msg.starts_with("change user name '") {
        let q = quoted(msg);
        if let Some(n) = q.get(1) {
            ev.fields.insert("new_name".into(), n.clone().into());
        }
        set(ev, "user_modify", Severity::Medium, Outcome::Success, q.first().cloned(), None);
        return true;
    }
    if (msg.starts_with("lock user '") || msg.starts_with("unlock user '")) && msg.ends_with("' password") {
        let q = quoted(msg);
        ev.fields.insert("attribute".into(), if msg.starts_with("lock") { "lock" } else { "unlock" }.into());
        set(ev, "user_modify", Severity::Low, Outcome::Success, q.first().cloned(), None);
        return true;
    }
    if msg.starts_with("password for '") {
        let q = quoted(msg);
        if let Some(by) = q.get(1) {
            ev.actor = Some(Actor { user: Some(by.clone()), ..Default::default() });
        }
        set(ev, "password_change", Severity::Low, Outcome::Success, q.first().cloned(), None);
        return true;
    }
    if let Some(r) = msg.strip_prefix("changed password expiry for ") {
        ev.fields.insert("attribute".into(), "password_expiry".into());
        set(ev, "user_modify", Severity::Low, Outcome::Success, some_nonempty(r), None);
        return true;
    }
    if msg.starts_with("changed user '") && msg.contains("' shell to '") {
        let q = quoted(msg);
        ev.fields.insert("attribute".into(), "shell".into());
        if let Some(s) = q.get(1) {
            ev.fields.insert("new_value".into(), s.clone().into());
        }
        set(ev, "user_modify", Severity::Low, Outcome::Success, q.first().cloned(), None);
        return true;
    }
    false
}

// ---------------------------------------------------------------------------
// package managers (dnf / yum / zypper / PackageKit)
// ---------------------------------------------------------------------------

fn package_manager(msg: &str, ev: &mut Event) -> bool {
    for (prefix, action) in [
        ("Installed: ", "package_install"),
        ("Reinstalled: ", "package_install"),
        ("Upgraded: ", "package_upgrade"),
        ("Updated: ", "package_upgrade"),
        // Shared vocabulary has no downgrade action: flagged on package_upgrade.
        ("Downgraded: ", "package_upgrade"),
        ("Erased: ", "package_remove"),
        ("Removed: ", "package_remove"),
    ] {
        if let Some(pkg) = msg.strip_prefix(prefix) {
            ev.category = EventCategory::Inventory;
            ev.action = action.into();
            ev.outcome = Outcome::Success;
            ev.severity = Severity::Info;
            ev.fields.insert("package".into(), pkg.trim().into());
            if prefix == "Downgraded: " {
                ev.fields.insert("downgrade".into(), true.into());
                ev.severity = Severity::Medium;
            }
            return true;
        }
    }
    // PackageKit: "install-packages transaction /123_abc from uid 1000 finished with success after 2345ms"
    if let Some((role, rest)) = msg.split_once(" transaction ")
        && rest.contains(" finished with ")
    {
        ev.category = EventCategory::Inventory;
        ev.action = "package_transaction".into();
        let result = rest.split_once(" finished with ").map(|(_, r)| r.split_whitespace().next().unwrap_or(""));
        ev.outcome = if result == Some("success") { Outcome::Success } else { Outcome::Failure };
        ev.fields.insert("role".into(), role.into());
        return true;
    }
    false
}

// ---------------------------------------------------------------------------
// kernel
// ---------------------------------------------------------------------------

/// Parse `key=value key="quoted value"` pairs (audit / AppArmor / PAM style).
pub fn parse_kv(s: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        while i < b.len() && (b[i] == b' ' || b[i] == b';' || b[i] == b',') {
            i += 1;
        }
        let ks = i;
        while i < b.len() && b[i] != b'=' && b[i] != b' ' {
            i += 1;
        }
        if i >= b.len() || b[i] != b'=' {
            continue;
        }
        let key = &s[ks..i];
        i += 1;
        let val = if i < b.len() && (b[i] == b'"' || b[i] == b'\'') {
            let q = b[i];
            let vs = i + 1;
            i = vs;
            while i < b.len() && b[i] != q {
                i += 1;
            }
            let v = &s[vs..i.min(b.len())];
            i += 1;
            v
        } else {
            let vs = i;
            while i < b.len() && b[i] != b' ' {
                i += 1;
            }
            &s[vs..i]
        };
        if !key.is_empty() {
            out.push((key.to_string(), val.to_string()));
        }
    }
    out
}

fn kv_get<'a>(kv: &'a [(String, String)], k: &str) -> Option<&'a str> {
    kv.iter().find(|(a, _)| a == k).map(|(_, v)| v.as_str())
}

/// `name[pid]` at the end of `s`.
fn name_pid(s: &str) -> Option<(String, u32)> {
    let s = s.trim().trim_end_matches(':');
    let s = s.rsplit(' ').next().unwrap_or(s);
    let (name, pid) = s.split_once('[')?;
    Some((name.to_string(), pid.trim_end_matches(']').parse().ok()?))
}

/// Normalize a kernel message (shared by `linux.kernel` and `linux.journald`).
pub fn kernel(msg: &str, ev: &mut Event) {
    ev.category = EventCategory::Kernel;
    ev.action = "kernel_message".into();
    ev.process = None;
    // Strip a printk timestamp prefix ("[ 1234.567890] ") present in some log files.
    let msg = match msg.strip_prefix('[').and_then(|r| r.split_once("] ")) {
        Some((ts, rest)) if !ts.is_empty() && ts.chars().all(|c| c.is_ascii_digit() || c == '.' || c == ' ') => rest,
        _ => msg,
    };
    if (msg.contains("Out of memory") || msg.contains("out of memory")) && msg.contains("Killed process ") {
        let r = msg.split_once("Killed process ").map(|(_, r)| r).unwrap_or("");
        let pid = r.split_whitespace().next().and_then(|p| p.parse().ok());
        let name = r.split_once('(').and_then(|(_, n)| n.split_once(')')).map(|(n, _)| n.to_string());
        ev.action = "oom_kill".into();
        ev.severity = Severity::High;
        ev.outcome = Outcome::Success;
        ev.process = Some(ProcessInfo { pid, name, ..Default::default() });
        if msg.starts_with("Memory cgroup") {
            ev.fields.insert("cgroup_oom".into(), true.into());
        }
        return;
    }
    if let Some((head, tail)) = msg.split_once(": segfault at ") {
        if let Some((name, pid)) = name_pid(head) {
            ev.process = Some(ProcessInfo { pid: Some(pid), name: Some(name), ..Default::default() });
        }
        ev.action = "segfault".into();
        ev.severity = Severity::Medium;
        ev.fields.insert("fault".into(), "segfault".into());
        ev.fields.insert("address".into(), tail.split_whitespace().next().unwrap_or("").into());
        if let Some((_, lib)) = tail.split_once(" in ") {
            ev.fields.insert("in".into(), lib.split_whitespace().next().unwrap_or("").into());
        }
        return;
    }
    if let Some(r) = msg.strip_prefix("traps: ") {
        if let Some((np, kind)) = r.split_once(' ')
            && let Some((name, pid)) = name_pid(np)
        {
            ev.process = Some(ProcessInfo { pid: Some(pid), name: Some(name), ..Default::default() });
            let kind = kind.split(" ip").next().unwrap_or(kind);
            ev.fields.insert("fault".into(), kind.trim().into());
        }
        ev.action = "segfault".into();
        ev.severity = Severity::Medium;
        return;
    }
    if msg.contains("IN=") && msg.contains(" OUT=") && msg.contains("SRC=") {
        netfilter(msg, ev);
        return;
    }
    if let Some(i) = msg.find("apparmor=\"") {
        let kv = parse_kv(&msg[i..]);
        let status = kv_get(&kv, "apparmor").unwrap_or("");
        for k in ["operation", "profile", "name", "comm", "requested_mask", "denied_mask", "class", "info"] {
            if let Some(v) = kv_get(&kv, k) {
                ev.fields.insert(k.into(), v.into());
            }
        }
        ev.fields.insert("mac".into(), "apparmor".into());
        if let Some(pid) = kv_get(&kv, "pid").and_then(|p| p.parse().ok()) {
            ev.process = Some(ProcessInfo { pid: Some(pid), name: kv_get(&kv, "comm").map(str::to_string), ..Default::default() });
        }
        match status {
            "DENIED" => {
                ev.action = "mac_denial".into();
                ev.outcome = Outcome::Failure;
                ev.severity = Severity::Medium;
                if let Some(n) = kv_get(&kv, "name").filter(|n| n.starts_with('/')) {
                    ev.file = Some(FileInfo { path: n.to_string(), ..Default::default() });
                }
            }
            "ALLOWED" => {
                ev.action = "mac_complain".into();
                ev.severity = Severity::Low;
            }
            "STATUS" => {
                ev.category = EventCategory::Configuration;
                ev.action = "config_change".into();
                ev.severity = if kv_get(&kv, "operation") == Some("profile_remove") { Severity::Medium } else { Severity::Info };
            }
            _ => {}
        }
        return;
    }
    if let Some(i) = msg.find("avc:") {
        let r = &msg[i + 4..];
        if r.trim_start().starts_with("denied") {
            let perms = r.split_once('{').and_then(|(_, p)| p.split_once('}')).map(|(p, _)| p.trim().to_string());
            let kv = parse_kv(r.split_once('}').map(|x| x.1).unwrap_or(""));
            for k in ["comm", "name", "scontext", "tcontext", "tclass", "permissive"] {
                if let Some(v) = kv_get(&kv, k) {
                    ev.fields.insert(k.into(), v.into());
                }
            }
            if let Some(p) = perms {
                ev.fields.insert("permissions".into(), p.into());
            }
            ev.fields.insert("mac".into(), "selinux".into());
            if let Some(pid) = kv_get(&kv, "pid").and_then(|p| p.parse().ok()) {
                ev.process = Some(ProcessInfo { pid: Some(pid), name: kv_get(&kv, "comm").map(str::to_string), ..Default::default() });
            }
            let permissive = kv_get(&kv, "permissive") == Some("1");
            ev.action = "mac_denial".into();
            ev.outcome = if permissive { Outcome::Success } else { Outcome::Failure };
            ev.severity = if permissive { Severity::Low } else { Severity::Medium };
            return;
        }
    }
    if msg.contains("taints kernel") || msg.contains("tainting kernel") {
        ev.tags.push("taint".into());
        ev.severity = ev.severity.max(Severity::Medium);
        if let Some((m, _)) = msg.split_once(": ") {
            ev.fields.insert("module".into(), m.into());
        }
        return;
    }
    if msg.starts_with("Kernel panic")
        || msg.starts_with("BUG: ")
        || msg.starts_with("Oops")
        || msg.contains("soft lockup")
        || msg.contains("hard LOCKUP")
        || msg.starts_with("general protection fault")
    {
        ev.tags.push("kernel_fault".into());
        ev.severity = ev.severity.max(Severity::High);
        return;
    }
    if msg.starts_with("Lockdown: ") {
        ev.tags.push("lockdown".into());
        ev.severity = ev.severity.max(Severity::Medium);
    }
}

fn netfilter(msg: &str, ev: &mut Event) {
    let idx = msg.find("IN=").unwrap_or(0);
    let prefix = msg[..idx].trim();
    let kv = parse_kv(&msg[idx..]);
    let get = |k: &str| kv_get(&kv, k).filter(|v| !v.is_empty()).map(str::to_string);
    let p = prefix.to_ascii_uppercase();
    let action = if ["BLOCK", "DROP", "REJECT", "DENY"].iter().any(|w| p.contains(w)) {
        "firewall_block"
    } else if ["ALLOW", "ACCEPT"].iter().any(|w| p.contains(w)) {
        "firewall_allow"
    } else {
        "firewall_log"
    };
    let (inp, out) = (get("IN"), get("OUT"));
    let direction = match (&inp, &out) {
        (Some(_), None) => Some("inbound"),
        (None, Some(_)) => Some("outbound"),
        (Some(_), Some(_)) => Some("forward"),
        _ => None,
    };
    ev.category = EventCategory::Network;
    ev.action = action.into();
    ev.outcome = if action == "firewall_block" { Outcome::Failure } else { Outcome::Success };
    ev.severity = if action == "firewall_block" { Severity::Low } else { Severity::Info };
    if !prefix.is_empty() {
        ev.fields.insert("log_prefix".into(), prefix.into());
    }
    ev.network = Some(NetworkInfo {
        direction: direction.map(str::to_string),
        protocol: get("PROTO").map(|p| p.to_ascii_lowercase()),
        src_ip: get("SRC"),
        src_port: get("SPT").and_then(|p| p.parse().ok()),
        dst_ip: get("DST"),
        dst_port: get("DPT").and_then(|p| p.parse().ok()),
        interface: inp.or(out),
        ..Default::default()
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(ident: &str, msg: &str) -> LogRecord {
        LogRecord { ident: ident.into(), message: msg.into(), pid: Some(4242), source_kind: "journald", ..Default::default() }
    }
    fn n(ident: &str, msg: &str) -> Event {
        normalize(&rec(ident, msg), "linux.test", &PrivacyPolicy::default())
    }
    fn a(ev: &Event) -> &AuthInfo {
        ev.auth.as_ref().expect("auth")
    }

    #[test]
    fn domains() {
        assert_eq!(domain(&rec("sshd-session", "x")), Domain::Auth);
        assert_eq!(domain(&rec("CRON", "x")), Domain::Cron);
        assert_eq!(domain(&rec("kernel", "x")), Domain::Kernel);
        let mut r = rec("", "x");
        r.transport = Some("kernel".into());
        assert_eq!(domain(&r), Domain::Kernel);
        assert_eq!(domain(&rec("nginx", "x")), Domain::General);
    }

    #[test]
    fn ssh_accepted_password_and_publickey() {
        let e = n("sshd", "Accepted password for alice from 192.168.1.5 port 52211 ssh2");
        assert_eq!((e.category, e.action.as_str(), e.outcome), (EventCategory::Authentication, "login_success", Outcome::Success));
        let au = a(&e);
        assert_eq!(au.user.as_deref(), Some("alice"));
        assert_eq!(au.src_ip.as_deref(), Some("192.168.1.5"));
        assert_eq!(au.src_port, Some(52211));
        assert_eq!(au.method.as_deref(), Some("password"));
        assert_eq!(au.service.as_deref(), Some("sshd"));

        let e = n("sshd-session", "Accepted publickey for root from ::1 port 40022 ssh2: ED25519 SHA256:Xk3bOX0Pn4m+0d7Xh8b/abc");
        assert_eq!(a(&e).src_ip.as_deref(), Some("::1"));
        assert_eq!(a(&e).method.as_deref(), Some("publickey"));
        assert_eq!(e.fields["key_type"], "ED25519");
        assert_eq!(e.fields["key_fingerprint"], "SHA256:Xk3bOX0Pn4m+0d7Xh8b/abc");
        assert_eq!(e.severity, Severity::Low);

        let e = n("sshd", "Accepted keyboard-interactive/pam for bob from 2001:db8::7 port 1022 ssh2");
        assert_eq!(a(&e).method.as_deref(), Some("keyboard-interactive"));
        assert_eq!(a(&e).src_ip.as_deref(), Some("2001:db8::7"));
    }

    #[test]
    fn ssh_failures() {
        let e = n("sshd", "Failed password for invalid user admin from 203.0.113.9 port 50122 ssh2");
        assert_eq!((e.action.as_str(), e.outcome), ("login_failed", Outcome::Failure));
        assert_eq!(a(&e).user.as_deref(), Some("admin"));
        assert_eq!(a(&e).reason.as_deref(), Some("invalid user"));
        assert_eq!(e.fields["invalid_user"], true);

        let e = n("sshd", "Failed publickey for alice from fe80::1%eth0 port 22 ssh2: RSA SHA256:abc");
        assert_eq!(a(&e).src_ip.as_deref(), Some("fe80::1%eth0"));
        assert_eq!(a(&e).method.as_deref(), Some("publickey"));

        // Odd user names: spaces and the word "from" inside the name.
        let e = n("sshd", "Failed password for invalid user john from x from 198.51.100.2 port 4711 ssh2");
        assert_eq!(a(&e).user.as_deref(), Some("john from x"));
        assert_eq!(a(&e).src_ip.as_deref(), Some("198.51.100.2"));
        let e = n("sshd", "Invalid user  from 198.51.100.2 port 4711");
        assert_eq!(a(&e).user, None);
        assert_eq!(e.action, "login_failed");
        let e = n("sshd", "Invalid user ${jndi:ldap://x} from 198.51.100.3 port 1");
        assert_eq!(a(&e).user.as_deref(), Some("${jndi:ldap://x}"));

        let e = n("sshd", "error: maximum authentication attempts exceeded for root from 203.0.113.9 port 50122 ssh2 [preauth]");
        assert_eq!(e.severity, Severity::Medium);
        assert!(e.tags.contains(&"too_many_failures".to_string()));
        assert_eq!(a(&e).user.as_deref(), Some("root"));

        let e = n("sshd", "PAM 2 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.9  user=root");
        assert_eq!(e.action, "login_failed");
        assert_eq!(a(&e).src_ip.as_deref(), Some("203.0.113.9"));
        assert_eq!(e.fields["failure_count"], 3);

        let e = n("sshd", "User root from 10.1.1.1 not allowed because not listed in AllowUsers");
        assert_eq!(e.action, "login_failed");
        assert_eq!(a(&e).src_ip.as_deref(), Some("10.1.1.1"));
    }

    #[test]
    fn ssh_disconnects() {
        let e = n("sshd", "Disconnected from user alice 192.168.1.5 port 52211");
        assert_eq!(e.action, "logout");
        assert_eq!(a(&e).user.as_deref(), Some("alice"));
        let e = n("sshd", "Connection closed by authenticating user root 203.0.113.9 port 50122 [preauth]");
        assert_eq!(e.action, "disconnect");
        assert_eq!(e.fields["preauth"], true);
        assert_eq!(a(&e).user.as_deref(), Some("root"));
        let e = n("sshd", "Disconnecting authenticating user root 203.0.113.9 port 50122: Too many authentication failures [preauth]");
        assert_eq!(e.severity, Severity::Medium);
        let e = n("sshd", "Received disconnect from 192.168.1.5 port 52211:11: disconnected by user");
        assert_eq!(e.action, "disconnect");
        assert_eq!(a(&e).src_port, Some(52211));
        let e = n("sshd", "Connection closed by 203.0.113.9 port 40000 [preauth]");
        assert_eq!(a(&e).src_ip.as_deref(), Some("203.0.113.9"));
        let e = n("sshd", "Server listening on 0.0.0.0 port 22.");
        assert_eq!(e.category, EventCategory::Log);
    }

    #[test]
    fn sudo_lines() {
        let e = n("sudo", "   alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id -u");
        assert_eq!((e.action.as_str(), e.outcome), ("sudo", Outcome::Success));
        assert_eq!(a(&e).user.as_deref(), Some("alice"));
        assert_eq!(a(&e).target_user.as_deref(), Some("root"));
        assert_eq!(a(&e).command.as_deref(), Some("/usr/bin/id -u"));
        assert_eq!(e.fields["tty"], "pts/0");
        assert_eq!(e.fields["cwd"], "/home/alice");
        assert_eq!(e.actor.as_ref().unwrap().user.as_deref(), Some("alice"));

        let e = n("sudo", "bob : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/sh -c 'a ; b'");
        assert_eq!(e.outcome, Outcome::Failure);
        assert_eq!(e.severity, Severity::Medium);
        assert_eq!(a(&e).reason.as_deref(), Some("3 incorrect password attempts"));
        assert_eq!(a(&e).command.as_deref(), Some("/bin/sh -c 'a ; b'"));

        let e = n("sudo", "mallory : user NOT in sudoers ; TTY=pts/2 ; PWD=/home/mallory ; USER=root ; COMMAND=/bin/cat /etc/shadow");
        assert_eq!(e.severity, Severity::High);
        assert!(e.tags.contains(&"not_in_sudoers".to_string()));

        let e = n("sudo", "root : PWD=/root ; USER=postgres ; COMMAND=/usr/bin/psql");
        assert_eq!(a(&e).target_user.as_deref(), Some("postgres"));
        assert_eq!(e.severity, Severity::Info);
    }

    #[test]
    fn sudo_privacy_drops_command() {
        let p = PrivacyPolicy { collect_cmdline: false, collect_raw: true, ..Default::default() };
        let mut r = rec("sudo", "alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/mysql -psecret");
        r.raw = Some("raw".into());
        let e = normalize(&r, "m", &p);
        assert_eq!(a(&e).command, None);
        assert!(!e.message.contains("secret"));
        assert!(e.raw.is_none());
    }

    #[test]
    fn su_and_login() {
        let e = n("su", "(to root) alice on pts/0");
        assert_eq!((e.action.as_str(), e.outcome), ("privilege_escalation", Outcome::Success));
        assert_eq!(a(&e).target_user.as_deref(), Some("root"));
        assert_eq!(a(&e).user.as_deref(), Some("alice"));
        let e = n("su", "FAILED SU (to root) alice on pts/0");
        assert_eq!(e.outcome, Outcome::Failure);
        let e = n("su", "(to postgres) root on pts/3");
        assert_eq!(e.action, "login_success");
        let e = n("su", "- pts/4 bob:root");
        assert_eq!((e.action.as_str(), e.outcome), ("privilege_escalation", Outcome::Failure));

        let e = n("login", "ROOT LOGIN ON pts/1");
        assert_eq!((e.action.as_str(), a(&e).user.as_deref()), ("login_success", Some("root")));
        let e = n("login", "FAILED LOGIN (1) on '/dev/tty1' FOR 'alice', Authentication failure");
        assert_eq!(e.action, "login_failed");
        assert_eq!(a(&e).user.as_deref(), Some("alice"));
        assert_eq!(a(&e).reason.as_deref(), Some("Authentication failure"));
        assert_eq!(e.fields["tty"], "/dev/tty1");
    }

    #[test]
    fn pam_lines() {
        let e = n("sshd-session", "pam_unix(sshd:session): session opened for user alice(uid=1000) by alice(uid=0)");
        assert_eq!(e.action, "session_open");
        assert_eq!(a(&e).user.as_deref(), Some("alice"));
        assert_eq!(a(&e).service.as_deref(), Some("sshd"));
        let e = n("sudo", "pam_unix(sudo:session): session opened for user root(uid=0) by alice(uid=1000)");
        assert_eq!(e.actor.as_ref().unwrap().user.as_deref(), Some("alice"));
        assert_eq!(a(&e).user.as_deref(), Some("root"));
        let e = n("sshd", "pam_unix(sshd:session): session closed for user alice");
        assert_eq!(e.action, "session_close");
        let e = n(
            "su",
            "pam_unix(su:auth): authentication failure; logname=alice uid=1000 euid=0 tty=/dev/pts/0 ruser=alice rhost=  user=root",
        );
        assert_eq!((e.action.as_str(), e.outcome), ("auth_failure", Outcome::Failure));
        assert_eq!(a(&e).user.as_deref(), Some("root"));
        assert_eq!(a(&e).src_ip, None);
        let e = n("sshd", "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=2001:db8::1  user=bob");
        assert_eq!(a(&e).src_ip.as_deref(), Some("2001:db8::1"));
        let e = n("passwd", "pam_unix(passwd:chauthtok): password changed for bob");
        assert_eq!((e.category, e.action.as_str()), (EventCategory::Account, "password_change"));
        let e = n("sshd", "pam_faillock(sshd:auth): Consecutive login failures for user bob account temporarily locked");
        assert_eq!(e.action, "account_locked");
        assert_eq!(a(&e).user.as_deref(), Some("bob"));
    }

    #[test]
    fn systemd_lifecycle() {
        let e = n("systemd", "Started ilios-test.service - ILIOS throwaway unit.");
        assert_eq!((e.category, e.action.as_str()), (EventCategory::Service, "service_start"));
        assert_eq!(e.service.as_ref().unwrap().name, "ilios-test.service");
        let e = n("systemd", "Stopped nginx.service - A high performance web server.");
        assert_eq!(e.action, "service_stop");
        let e = n("systemd", "ilios-fail.service: Failed with result 'exit-code'.");
        assert_eq!((e.action.as_str(), e.outcome), ("service_failed", Outcome::Failure));
        assert_eq!(e.fields["result"], "exit-code");
        let e = n("systemd", "Failed to start ilios-fail.service - Fails.");
        assert_eq!(e.action, "service_failed");
        let e = n("systemd", "Started session-3.scope - Session 3 of User alice.");
        assert_eq!(e.category, EventCategory::Log);
        assert_eq!(e.fields["subject_unit"], "session-3.scope");
        let e = n("systemd", "ilios-fail.service: Main process exited, code=exited, status=1/FAILURE");
        assert_eq!(e.category, EventCategory::Log);
        assert_eq!(e.fields["exit"], "code=exited, status=1/FAILURE");
        // Old systemd without unit names in the text uses the UNIT= field.
        let mut r = rec("systemd", "Started OpenBSD Secure Shell server.");
        r.subject_unit = Some("ssh.service".into());
        let e = normalize(&r, "m", &PrivacyPolicy::default());
        assert_eq!(e.service.as_ref().unwrap().name, "ssh.service");
    }

    #[test]
    fn cron_and_at() {
        let e = n("CRON", "(root) CMD (   cd / && run-parts --report /etc/cron.hourly)");
        assert_eq!((e.category, e.action.as_str()), (EventCategory::ScheduledTask, "task_run"));
        assert_eq!(e.fields["run_as"], "root");
        assert_eq!(e.fields["command"], "cd / && run-parts --report /etc/cron.hourly");
        let e = n("CRON", "(alice) CMD (echo (nested) > /tmp/x)");
        assert_eq!(e.fields["command"], "echo (nested) > /tmp/x");
        let e = n("anacron", "Job `cron.daily' started");
        assert_eq!(e.fields["task_name"], "cron.daily");
        let e = n("atd", "Starting job 3 (a0000301a2b3c4) for user 'alice' (1000)");
        assert_eq!(e.fields["run_as"], "alice");
        let e = n("CRON", "(CRON) info (No MTA installed, discarding output)");
        assert_eq!(e.category, EventCategory::Log);
    }

    #[test]
    fn pkexec_polkit_logind() {
        let e = n("pkexec", "alice: Executing command [USER=root] [TTY=/dev/pts/0] [CWD=/home/alice] [COMMAND=/usr/bin/bash -c 'x[1]']");
        assert_eq!((e.action.as_str(), e.outcome), ("privilege_escalation", Outcome::Success));
        assert_eq!(a(&e).command.as_deref(), Some("/usr/bin/bash -c 'x[1]'"));
        assert_eq!(e.fields["cwd"], "/home/alice");
        let e = n(
            "pkexec",
            "bob: Error executing command as another user: Not authorized [USER=root] [TTY=unknown] [CWD=/] [COMMAND=/usr/bin/id]",
        );
        assert_eq!(e.outcome, Outcome::Failure);
        assert_eq!(a(&e).reason.as_deref(), Some("Error executing command as another user: Not authorized"));
        let e = n(
            "polkitd",
            "Operator of unix-session:2 successfully authenticated as unix-user:root to gain TEMPORARY authorization for action org.freedesktop.systemd1.manage-units for system-bus-name::1.88 [systemctl restart nginx] (owned by unix-user:alice)",
        );
        assert_eq!(e.action, "privilege_escalation");
        assert_eq!(a(&e).user.as_deref(), Some("alice"));
        assert_eq!(e.fields["polkit_action"], "org.freedesktop.systemd1.manage-units");
        let e = n("systemd-logind", "New session 3 of user alice.");
        assert_eq!((e.action.as_str(), a(&e).user.as_deref()), ("session_open", Some("alice")));
        let e = n("systemd-logind", "New session '12' of user 'bob' with class 'user' and type 'tty'.");
        assert_eq!(a(&e).user.as_deref(), Some("bob"));
        assert_eq!(e.fields["session_id"], "12");
        assert_eq!(e.fields["session_type"], "tty");
        assert_eq!(n("systemd-logind", "Session 3 logged out. Waiting for processes to exit.").action, "logout");
        assert_eq!(n("systemd-logind", "Removed session 3.").action, "session_close");
    }

    #[test]
    fn account_tools() {
        let e = n("useradd", "new user: name=bob, UID=1001, GID=1001, home=/home/bob, shell=/bin/sh, from=/dev/pts/0");
        assert_eq!((e.category, e.action.as_str()), (EventCategory::Account, "user_create"));
        assert_eq!(e.fields["target_user"], "bob");
        assert_eq!(e.severity, Severity::Medium);
        let e = n("useradd", "new user: name=toor, UID=0, GID=0, home=/root, shell=/bin/bash, from=none");
        assert_eq!(e.severity, Severity::Critical);
        assert_eq!(n("useradd", "new group: name=bob, GID=1001").action, "group_create");
        let e = n("usermod", "add 'bob' to group 'sudo'");
        assert_eq!((e.action.as_str(), e.severity), ("group_member_add", Severity::High));
        assert_eq!(e.fields["group"], "sudo");
        assert_eq!(n("usermod", "add 'bob' to shadow group 'sudo'").category, EventCategory::Log);
        assert_eq!(n("userdel", "delete user 'bob'").action, "user_delete");
        assert_eq!(n("userdel", "removed group 'bob' owned by 'bob'").action, "group_delete");
        assert_eq!(n("groupdel", "group 'devs' removed").action, "group_delete");
        assert_eq!(n("groupdel", "group 'devs' removed from /etc/group").category, EventCategory::Log);
        let e = n("usermod", "change user 'bob' UID from '1001' to '0'");
        assert_eq!((e.action.as_str(), e.severity), ("user_modify", Severity::Critical));
        let e = n("gpasswd", "user bob added by root to group docker");
        assert_eq!((e.action.as_str(), e.severity), ("group_member_add", Severity::High));
        assert_eq!(n("gpasswd", "user bob removed by root from group docker").action, "group_member_remove");
        assert_eq!(n("passwd", "password for 'bob' changed by 'root'").action, "password_change");
        assert_eq!(n("chage", "changed password expiry for bob").action, "user_modify");
    }

    #[test]
    fn packages() {
        let e = n("dnf", "Installed: nano-2.9.8-1.el8.x86_64");
        assert_eq!((e.category, e.action.as_str()), (EventCategory::Inventory, "package_install"));
        assert_eq!(e.fields["package"], "nano-2.9.8-1.el8.x86_64");
        assert_eq!(n("yum", "Erased: nano").action, "package_remove");
        let e = n("PackageKit", "install-packages transaction /123_abc from uid 1000 finished with success after 2345ms");
        assert_eq!((e.action.as_str(), e.outcome), ("package_transaction", Outcome::Success));
    }

    fn k(msg: &str) -> Event {
        let mut r = rec("kernel", msg);
        r.transport = Some("kernel".into());
        r.priority = Some(6);
        normalize(&r, "linux.kernel", &PrivacyPolicy::default())
    }

    #[test]
    fn kernel_messages() {
        let e = k(
            "Out of memory: Killed process 9123 (stress-ng) total-vm:2097152kB, anon-rss:1048576kB, file-rss:0kB, shmem-rss:0kB, UID:0 pgtables:2100kB oom_score_adj:0",
        );
        assert_eq!((e.action.as_str(), e.severity), ("oom_kill", Severity::High));
        assert_eq!(e.process.as_ref().unwrap().pid, Some(9123));
        assert_eq!(e.process.as_ref().unwrap().name.as_deref(), Some("stress-ng"));
        let e = k(
            "a.out[4711]: segfault at 0 ip 000055d5c5f2d139 sp 00007ffd8a3c1e70 error 6 in a.out[55d5c5f2d000+1000] likely on CPU 3 (core 3, socket 0)",
        );
        assert_eq!(e.action, "segfault");
        assert_eq!(e.process.as_ref().unwrap().pid, Some(4711));
        assert_eq!(e.fields["in"], "a.out[55d5c5f2d000+1000]");
        let e = k("traps: crashy[77] general protection fault ip:401136 sp:7ffc error:0 in crashy[401000+1000]");
        assert_eq!(e.fields["fault"], "general protection fault");
        let e = k(
            "[UFW BLOCK] IN=eth0 OUT= MAC=00:15:5d:aa:bb:cc SRC=203.0.113.5 DST=172.20.1.2 LEN=60 TOS=0x00 PREC=0x00 TTL=52 ID=1 DF PROTO=TCP SPT=40404 DPT=22 WINDOW=64240 RES=0x00 SYN URGP=0",
        );
        assert_eq!((e.category, e.action.as_str()), (EventCategory::Network, "firewall_block"));
        let net = e.network.as_ref().unwrap();
        assert_eq!(net.src_ip.as_deref(), Some("203.0.113.5"));
        assert_eq!(net.dst_port, Some(22));
        assert_eq!(net.protocol.as_deref(), Some("tcp"));
        assert_eq!(net.direction.as_deref(), Some("inbound"));
        let e = k(
            "audit: type=1400 audit(1765000000.123:45): apparmor=\"DENIED\" operation=\"open\" class=\"file\" profile=\"/usr/sbin/cupsd\" name=\"/etc/shadow\" pid=812 comm=\"cupsd\" requested_mask=\"r\" denied_mask=\"r\" fsuid=0 ouid=0",
        );
        assert_eq!(e.action, "mac_denial");
        assert_eq!(e.file.as_ref().unwrap().path, "/etc/shadow");
        assert_eq!(e.fields["profile"], "/usr/sbin/cupsd");
        let e = k(
            "audit: type=1400 audit(1765000000.1:2): apparmor=\"STATUS\" operation=\"profile_load\" profile=\"unconfined\" name=\"nvidia_modprobe\" pid=1 comm=\"apparmor_parser\"",
        );
        assert_eq!((e.category, e.action.as_str()), (EventCategory::Configuration, "config_change"));
        let e = k(
            "audit: type=1400 audit(1.2:3): avc:  denied  { read write } for  pid=1234 comm=\"httpd\" name=\"secret\" dev=\"sda1\" ino=42 scontext=system_u:system_r:httpd_t:s0 tcontext=unconfined_u:object_r:user_home_t:s0 tclass=file permissive=0",
        );
        assert_eq!(e.action, "mac_denial");
        assert_eq!(e.fields["permissions"], "read write");
        assert_eq!(e.fields["tclass"], "file");
        let e = k("evil: loading out-of-tree module taints kernel.");
        assert!(e.tags.contains(&"taint".to_string()));
        assert_eq!(e.severity, Severity::Medium);
        let e = k("usb 1-1: new high-speed USB device number 2 using xhci_hcd");
        assert_eq!((e.category, e.action.as_str(), e.severity), (EventCategory::Kernel, "kernel_message", Severity::Info));
    }

    #[test]
    fn generic_records() {
        let mut r = rec("nginx", "worker process exited");
        r.priority = Some(3);
        let e = normalize(&r, "linux.journald", &PrivacyPolicy::default());
        assert_eq!((e.category, e.action.as_str(), e.severity), (EventCategory::Log, "log_record", Severity::Medium));
        assert_eq!(e.source.as_ref().unwrap().provider.as_deref(), Some("nginx"));
        assert_eq!(severity_from_priority(Some(0)), Severity::Critical);
        assert_eq!(severity_from_priority(Some(4)), Severity::Low);
        assert_eq!(severity_from_priority(None), Severity::Info);
    }

    #[test]
    fn kv_parser() {
        let kv = parse_kv("a=1 b=\"two words\" c='x' d= e=5");
        assert_eq!(kv_get(&kv, "b"), Some("two words"));
        assert_eq!(kv_get(&kv, "c"), Some("x"));
        assert_eq!(kv_get(&kv, "d"), Some(""));
        assert_eq!(kv_get(&kv, "e"), Some("5"));
    }
}
