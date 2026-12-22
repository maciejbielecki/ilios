//! `linux.security_config` — semantic diffing of security-relevant host
//! configuration: accounts, groups, shadow metadata, sudoers, sshd, PAM,
//! ld.so.preload, authorized_keys, /etc/hosts, sysctls, SELinux/AppArmor.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use ilios_core::{
    AuthInfo, Capability, Collector, CollectorContext, CollectorError, Event, EventCategory, EventSource, ModuleManifest, Outcome,
    PrivacyPolicy, ProbeEnv, Severity,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::Digest;

use crate::messages::PRIVILEGED_GROUPS;
use crate::netlink::network_namespace;
use crate::util::{StateFile, list_dir, manifest, parse_settings, read_trim, read_user_text, sleep_or_cancel, user_homes};

pub const ID: &str = "linux.security_config";

// ---------------------------------------------------------------------------
// Parsers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PwEntry {
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub shell: String,
}

pub fn parse_passwd(text: &str) -> BTreeMap<String, PwEntry> {
    text.lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            if f.len() < 7 {
                return None;
            }
            Some((f[0].to_string(), PwEntry { uid: f[2].parse().ok()?, gid: f[3].parse().ok()?, home: f[5].into(), shell: f[6].into() }))
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrEntry {
    pub gid: u32,
    pub members: BTreeSet<String>,
}

pub fn parse_group(text: &str) -> BTreeMap<String, GrEntry> {
    text.lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            if f.len() < 4 {
                return None;
            }
            let members = f[3].split(',').map(str::trim).filter(|m| !m.is_empty()).map(str::to_string).collect();
            Some((f[0].to_string(), GrEntry { gid: f[2].parse().ok()?, members }))
        })
        .collect()
}

/// Shadow metadata. The password hash itself is never stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowMeta {
    /// Days since epoch of the last password change.
    pub last_change: Option<i64>,
    /// Hash field starts with `!` or `*` (locked / no password login).
    pub locked: bool,
    /// Hash field empty: login without password.
    pub empty: bool,
    pub max_days: Option<i64>,
    pub expire: Option<i64>,
}

pub fn parse_shadow(text: &str) -> BTreeMap<String, ShadowMeta> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            if f.len() < 8 {
                return None;
            }
            let h = f[1];
            Some((
                f[0].to_string(),
                ShadowMeta {
                    last_change: f[2].parse().ok(),
                    locked: h.starts_with('!') || h.starts_with('*'),
                    empty: h.is_empty(),
                    max_days: f[4].parse().ok(),
                    expire: f[7].parse().ok(),
                },
            ))
        })
        .collect()
}

/// Normalized logical lines of a config file: comments and blank lines
/// removed, continuations joined, whitespace collapsed.
pub fn logical_lines(text: &str, keep_hash_include: bool) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for raw in text.lines() {
        let mut l = raw.trim().to_string();
        let is_include = keep_hash_include && (l.starts_with("#include") || l.starts_with("#includedir"));
        if !is_include {
            if l.starts_with('#') {
                l.clear();
            } else if let Some(i) = l.find(" #") {
                l.truncate(i);
            }
        }
        let cont = l.ends_with('\\');
        let piece = l.trim_end_matches('\\').trim();
        if !piece.is_empty() {
            if !cur.is_empty() {
                cur.push(' ');
            }
            cur.push_str(piece);
        }
        if !cont && !cur.is_empty() {
            out.push(cur.split_whitespace().collect::<Vec<_>>().join(" "));
            cur.clear();
        }
    }
    if !cur.is_empty() {
        out.push(cur.split_whitespace().collect::<Vec<_>>().join(" "));
    }
    out
}

/// sshd options that may appear several times and accumulate.
const SSHD_MULTI: &[&str] = &[
    "acceptenv",
    "allowusers",
    "allowgroups",
    "denyusers",
    "denygroups",
    "hostkey",
    "listenaddress",
    "port",
    "subsystem",
    "setenv",
    "include",
];

/// Parse sshd_config (with `Include` expansion via `read`) into effective
/// `key → value` (first value wins, as in sshd). Keys inside `Match` blocks
/// are prefixed with `match <criteria>/`.
pub fn parse_sshd(text: &str, read: &dyn Fn(&str) -> Vec<(String, String)>, depth: usize) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut prefix = String::new();
    for l in logical_lines(text, false) {
        let (k, v) = match l.split_once([' ', '\t', '=']) {
            Some((k, v)) => (k.trim().to_ascii_lowercase(), v.trim().trim_start_matches('=').trim().to_string()),
            None => (l.to_ascii_lowercase(), String::new()),
        };
        if k == "match" {
            prefix = if v.eq_ignore_ascii_case("all") { String::new() } else { format!("match {v}/") };
            continue;
        }
        if k == "include" && depth < 4 {
            for pattern in v.split_whitespace() {
                for (path, content) in read(pattern) {
                    let _ = path;
                    out.extend(parse_sshd(&content, read, depth + 1).into_iter().map(|(k, v)| (format!("{prefix}{k}"), v)));
                }
            }
            continue;
        }
        out.push((format!("{prefix}{k}"), v));
    }
    out
}

pub fn effective_sshd(entries: Vec<(String, String)>) -> BTreeMap<String, String> {
    let mut m: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in entries {
        let base = k.rsplit('/').next().unwrap_or(&k).to_string();
        if SSHD_MULTI.contains(&base.as_str()) {
            m.entry(k)
                .and_modify(|e| {
                    e.push_str(", ");
                    e.push_str(&v);
                })
                .or_insert(v);
        } else {
            m.entry(k).or_insert(v);
        }
    }
    m
}

/// Expand a simple glob (`*` in the file name only) relative to /etc/ssh.
fn glob_files(pattern: &str) -> Vec<PathBuf> {
    let p = if pattern.starts_with('/') { PathBuf::from(pattern) } else { Path::new("/etc/ssh").join(pattern) };
    let name = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    if !name.contains('*') {
        return vec![p];
    }
    let dir = p.parent().map(Path::to_path_buf).unwrap_or_default();
    let (pre, suf) = name.split_once('*').unwrap_or((&name, ""));
    let mut v: Vec<PathBuf> = list_dir(&dir)
        .into_iter()
        .filter(|f| {
            f.file_name().is_some_and(|n| {
                let n = n.to_string_lossy();
                n.starts_with(pre) && n.ends_with(suf) && n.len() >= pre.len() + suf.len()
            })
        })
        .collect();
    v.sort();
    v
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthKey {
    pub key_type: String,
    pub comment: String,
    pub options: String,
}

/// Parse an authorized_keys file → fingerprint (`SHA256:…`) → key.
pub fn parse_authorized_keys(text: &str) -> BTreeMap<String, AuthKey> {
    let mut out = BTreeMap::new();
    for l in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        // Tokenize respecting double quotes in the options field.
        let mut toks: Vec<String> = Vec::new();
        let mut cur = String::new();
        let mut q = false;
        for c in l.chars() {
            match c {
                '"' => {
                    q = !q;
                    cur.push(c);
                }
                c if c.is_whitespace() && !q => {
                    if !cur.is_empty() {
                        toks.push(std::mem::take(&mut cur));
                    }
                }
                c => cur.push(c),
            }
        }
        if !cur.is_empty() {
            toks.push(cur);
        }
        let is_type = |t: &str| t.starts_with("ssh-") || t.starts_with("ecdsa-") || t.starts_with("sk-");
        let Some(i) = toks.iter().position(|t| is_type(t)) else { continue };
        let Some(blob) = toks.get(i + 1) else { continue };
        let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(blob) else { continue };
        let fp = format!("SHA256:{}", base64::engine::general_purpose::STANDARD_NO_PAD.encode(sha2::Sha256::digest(&bytes)));
        out.insert(fp, AuthKey { key_type: toks[i].clone(), comment: toks[i + 2..].join(" "), options: toks[..i].join(" ") });
    }
    out
}

pub const SYSCTLS: &[&str] = &[
    "kernel.randomize_va_space",
    "kernel.kptr_restrict",
    "kernel.dmesg_restrict",
    "kernel.yama.ptrace_scope",
    "kernel.unprivileged_bpf_disabled",
    "kernel.modules_disabled",
    "kernel.kexec_load_disabled",
    "kernel.perf_event_paranoid",
    "kernel.sysrq",
    "kernel.core_pattern",
    "fs.suid_dumpable",
    "fs.protected_symlinks",
    "fs.protected_hardlinks",
    "fs.protected_fifos",
    "fs.protected_regular",
    "net.ipv4.ip_forward",
    "net.ipv6.conf.all.forwarding",
    "net.ipv4.conf.all.accept_redirects",
    "net.ipv4.conf.all.send_redirects",
    "net.ipv4.conf.all.accept_source_route",
    "net.ipv4.conf.all.rp_filter",
    "net.ipv4.tcp_syncookies",
    "user.max_user_namespaces",
    "kernel.unprivileged_userns_clone",
];

/// `(sysctl, weakening value)`: a change *to* this value lowers hardening.
const WEAKENING: &[(&str, &str)] = &[
    ("kernel.randomize_va_space", "0"),
    ("kernel.kptr_restrict", "0"),
    ("kernel.dmesg_restrict", "0"),
    ("kernel.yama.ptrace_scope", "0"),
    ("kernel.unprivileged_bpf_disabled", "0"),
    ("kernel.perf_event_paranoid", "-1"),
    ("fs.suid_dumpable", "1"),
    ("fs.protected_symlinks", "0"),
    ("fs.protected_hardlinks", "0"),
    ("net.ipv4.ip_forward", "1"),
    ("net.ipv4.conf.all.accept_redirects", "1"),
    ("net.ipv4.conf.all.accept_source_route", "1"),
    ("net.ipv4.tcp_syncookies", "0"),
];

/// `host_net`: `net.*` settings belong to a network namespace; those of a
/// namespace of our own say nothing about the host.
fn read_sysctls(host_net: bool) -> BTreeMap<String, String> {
    SYSCTLS
        .iter()
        .filter(|k| host_net || !k.starts_with("net."))
        .filter_map(|k| Some((k.to_string(), read_trim(format!("/proc/sys/{}", k.replace('.', "/")))?)))
        .collect()
}

fn read_mac() -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    if Path::new("/sys/fs/selinux").is_dir() {
        m.insert("selinux.enforcing".into(), read_trim("/sys/fs/selinux/enforce").unwrap_or_else(|| "?".into()));
    } else {
        m.insert("selinux.enforcing".into(), "absent".into());
    }
    m.insert("apparmor.enabled".into(), read_trim("/sys/module/apparmor/parameters/enabled").unwrap_or_else(|| "absent".into()));
    if let Ok(p) = std::fs::read_to_string("/sys/kernel/security/apparmor/profiles") {
        let enforce = p.lines().filter(|l| l.ends_with("(enforce)")).count();
        let complain = p.lines().filter(|l| l.ends_with("(complain)")).count();
        m.insert("apparmor.profiles_enforce".into(), enforce.to_string());
        m.insert("apparmor.profiles_complain".into(), complain.to_string());
    }
    m
}

// ---------------------------------------------------------------------------
// Snapshot
// ---------------------------------------------------------------------------

/// Kinds of line-diffed files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    Sudoers,
    Pam,
    Preload,
    Hosts,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    pub users: Option<BTreeMap<String, PwEntry>>,
    pub groups: Option<BTreeMap<String, GrEntry>>,
    pub shadow: Option<BTreeMap<String, ShadowMeta>>,
    /// path → (kind, lines)
    pub files: BTreeMap<String, (FileKind, Vec<String>)>,
    pub sshd: Option<BTreeMap<String, String>>,
    /// authorized_keys path → (owner, fingerprint → key)
    pub keys: BTreeMap<String, (String, BTreeMap<String, AuthKey>)>,
    pub sysctl: BTreeMap<String, String>,
    /// `sysctl` holds the `net.*` settings of the host (absent in the state
    /// of 0.1.3 and earlier, whose helper saw a network namespace of its own).
    #[serde(default)]
    pub host_net: bool,
    pub mac: BTreeMap<String, String>,
}

/// sudo ignores files in sudoers.d containing a '.' or ending in '~'.
fn sudoers_d_files(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = list_dir(dir)
        .into_iter()
        .filter(|p| {
            p.file_name().is_some_and(|n| {
                let n = n.to_string_lossy();
                !n.contains('.') && !n.ends_with('~')
            })
        })
        .collect();
    v.sort();
    v
}

pub fn take_snapshot(cfg: &Config) -> Snapshot {
    let host_net = network_namespace().is_ok();
    let mut s = Snapshot {
        users: std::fs::read_to_string("/etc/passwd").ok().map(|t| parse_passwd(&t)),
        groups: std::fs::read_to_string("/etc/group").ok().map(|t| parse_group(&t)),
        shadow: std::fs::read_to_string("/etc/shadow").ok().map(|t| parse_shadow(&t)),
        sysctl: read_sysctls(host_net),
        host_net,
        mac: read_mac(),
        ..Default::default()
    };
    let mut add = |p: &Path, kind: FileKind| {
        if let Ok(t) = std::fs::read_to_string(p) {
            s.files.insert(p.display().to_string(), (kind, logical_lines(&t, kind == FileKind::Sudoers)));
        }
    };
    add(Path::new("/etc/sudoers"), FileKind::Sudoers);
    for f in sudoers_d_files(Path::new("/etc/sudoers.d")) {
        add(&f, FileKind::Sudoers);
    }
    for f in list_dir(Path::new("/etc/pam.d")) {
        if f.is_file() {
            add(&f, FileKind::Pam);
        }
    }
    add(Path::new("/etc/ld.so.preload"), FileKind::Preload);
    add(Path::new("/etc/hosts"), FileKind::Hosts);
    let read = |pattern: &str| -> Vec<(String, String)> {
        glob_files(pattern).into_iter().filter_map(|p| Some((p.display().to_string(), std::fs::read_to_string(&p).ok()?))).collect()
    };
    s.sshd = std::fs::read_to_string("/etc/ssh/sshd_config").ok().map(|t| effective_sshd(parse_sshd(&t, &read, 0)));
    if cfg.authorized_keys {
        let mut homes = user_homes();
        if !homes.iter().any(|(u, _)| u == "root") {
            homes.push(("root".into(), PathBuf::from("/root")));
        }
        let mut seen = BTreeSet::new();
        for (user, home) in homes {
            for f in ["authorized_keys", "authorized_keys2"] {
                let p = home.join(".ssh").join(f);
                if !seen.insert(p.clone()) {
                    continue;
                }
                if let Ok(t) = read_user_text(&p) {
                    s.keys.insert(p.display().to_string(), (user.clone(), parse_authorized_keys(&t)));
                }
            }
        }
    }
    s
}

// ---------------------------------------------------------------------------
// Diff
// ---------------------------------------------------------------------------

fn src(path: &str) -> EventSource {
    EventSource { kind: "file".into(), name: Some(path.into()), ..Default::default() }
}

fn account(action: &str, sev: Severity, path: &str, user: Option<&str>, group: Option<&str>, msg: String) -> Event {
    let mut ev = Event::new(ID, EventCategory::Account, action).severity(sev).outcome(Outcome::Success).message(msg).source(src(path));
    if let Some(u) = user {
        ev.fields.insert("target_user".into(), u.into());
        ev.auth = Some(AuthInfo { user: Some(u.into()), ..Default::default() });
    }
    if let Some(g) = group {
        ev.fields.insert("group".into(), g.into());
    }
    ev.fields.insert("detected_by".into(), "file_diff".into());
    ev
}

fn config(sev: Severity, path: &str, setting: &str, msg: String) -> Event {
    let mut ev = Event::new(ID, EventCategory::Configuration, "config_change")
        .severity(sev)
        .outcome(Outcome::Success)
        .message(msg)
        .source(src(path));
    ev.fields.insert("config_file".into(), path.into());
    ev.fields.insert("setting".into(), setting.into());
    ev
}

fn is_login_shell(s: &str) -> bool {
    !(s.ends_with("/nologin")
        || s.ends_with("/false")
        || s.is_empty()
        || s.ends_with("/sync")
        || s.ends_with("/halt")
        || s.ends_with("/shutdown"))
}

fn diff_users(old: &BTreeMap<String, PwEntry>, new: &BTreeMap<String, PwEntry>, out: &mut Vec<Event>) {
    const P: &str = "/etc/passwd";
    for (n, e) in new {
        match old.get(n) {
            None => {
                let sev = if e.uid == 0 { Severity::Critical } else { Severity::Medium };
                let mut ev = account("user_create", sev, P, Some(n), None, format!("user {n} created (uid {}, shell {})", e.uid, e.shell));
                ev.fields.insert("uid".into(), e.uid.into());
                ev.fields.insert("gid".into(), e.gid.into());
                ev.fields.insert("home".into(), e.home.clone().into());
                ev.fields.insert("shell".into(), e.shell.clone().into());
                if e.uid == 0 {
                    ev.tags.push("uid0_account".into());
                }
                out.push(ev);
            }
            Some(o) if o != e => {
                let mut changes = Vec::new();
                let mut sev = Severity::Low;
                if o.uid != e.uid {
                    changes.push(format!("uid {} → {}", o.uid, e.uid));
                    if e.uid == 0 {
                        sev = Severity::Critical;
                    }
                }
                if o.gid != e.gid {
                    changes.push(format!("gid {} → {}", o.gid, e.gid));
                    if e.gid == 0 {
                        sev = sev.max(Severity::High);
                    }
                }
                if o.home != e.home {
                    changes.push(format!("home {} → {}", o.home, e.home));
                }
                if o.shell != e.shell {
                    changes.push(format!("shell {} → {}", o.shell, e.shell));
                    if !is_login_shell(&o.shell) && is_login_shell(&e.shell) {
                        sev = sev.max(Severity::Medium);
                    }
                }
                let mut ev = account("user_modify", sev, P, Some(n), None, format!("user {n} modified: {}", changes.join(", ")));
                ev.fields.insert("changes".into(), json!(changes));
                ev.fields.insert("uid".into(), e.uid.into());
                if sev == Severity::Critical {
                    ev.tags.push("uid0_account".into());
                }
                out.push(ev);
            }
            _ => {}
        }
    }
    for (n, e) in old {
        if !new.contains_key(n) {
            let mut ev = account("user_delete", Severity::Medium, P, Some(n), None, format!("user {n} deleted (uid {})", e.uid));
            ev.fields.insert("uid".into(), e.uid.into());
            out.push(ev);
        }
    }
}

fn diff_groups(old: &BTreeMap<String, GrEntry>, new: &BTreeMap<String, GrEntry>, out: &mut Vec<Event>) {
    const P: &str = "/etc/group";
    let empty = GrEntry { gid: 0, members: BTreeSet::new() };
    for (g, e) in new {
        let o = old.get(g);
        if o.is_none() {
            let mut ev = account("group_create", Severity::Low, P, None, Some(g), format!("group {g} created (gid {})", e.gid));
            ev.fields.insert("gid".into(), e.gid.into());
            out.push(ev);
        } else if let Some(o) = o
            && o.gid != e.gid
        {
            let mut ev = account("group_modify", Severity::Low, P, None, Some(g), format!("group {g} gid {} → {}", o.gid, e.gid));
            ev.fields.insert("gid".into(), e.gid.into());
            out.push(ev);
        }
        let o = o.unwrap_or(&empty);
        let privileged = PRIVILEGED_GROUPS.contains(&g.as_str()) || e.gid == 0;
        for m in e.members.difference(&o.members) {
            let sev = if privileged { Severity::High } else { Severity::Low };
            out.push(account("group_member_add", sev, P, Some(m), Some(g), format!("{m} added to group {g}")));
        }
        for m in o.members.difference(&e.members) {
            out.push(account("group_member_remove", Severity::Low, P, Some(m), Some(g), format!("{m} removed from group {g}")));
        }
    }
    for (g, e) in old {
        if !new.contains_key(g) {
            let mut ev = account("group_delete", Severity::Low, P, None, Some(g), format!("group {g} deleted"));
            ev.fields.insert("gid".into(), e.gid.into());
            out.push(ev);
        }
    }
}

fn diff_shadow(old: &BTreeMap<String, ShadowMeta>, new: &BTreeMap<String, ShadowMeta>, out: &mut Vec<Event>) {
    const P: &str = "/etc/shadow";
    for (u, e) in new {
        let o = old.get(u);
        if e.empty && o.is_none_or(|o| !o.empty) {
            out.push(
                account(
                    "user_modify",
                    Severity::High,
                    P,
                    Some(u),
                    None,
                    format!("account {u} has an empty password (login without password)"),
                )
                .field("change", "empty_password"),
            );
        }
        let Some(o) = o else { continue };
        if o.last_change != e.last_change && !e.empty {
            out.push(
                account("password_change", Severity::Low, P, Some(u), None, format!("password of {u} changed"))
                    .field("last_change_days", json!(e.last_change)),
            );
        }
        if o.locked != e.locked {
            let (c, sev) = if e.locked { ("locked", Severity::Low) } else { ("unlocked", Severity::Medium) };
            out.push(account("user_modify", sev, P, Some(u), None, format!("account {u} {c}")).field("change", c));
        }
        if o.max_days != e.max_days || o.expire != e.expire {
            out.push(
                account("user_modify", Severity::Low, P, Some(u), None, format!("password ageing/expiry of {u} changed"))
                    .field("change", "ageing")
                    .field("max_days", json!(e.max_days))
                    .field("expire_days", json!(e.expire)),
            );
        }
    }
}

fn line_severity(kind: FileKind, line: &str, added: bool) -> Severity {
    if !added {
        return match kind {
            FileKind::Preload => Severity::Medium,
            _ => Severity::Low,
        };
    }
    let l = line.to_ascii_lowercase();
    match kind {
        FileKind::Sudoers if l.contains("nopasswd") || l.contains("!authenticate") => Severity::High,
        FileKind::Sudoers if l.starts_with("#include") || l.starts_with("@include") => Severity::Medium,
        FileKind::Sudoers => Severity::Medium,
        FileKind::Pam
            if l.contains("pam_exec")
                || (l.contains("pam_permit") && (l.starts_with("auth") || l.starts_with("account")))
                || l.contains("nullok") =>
        {
            Severity::High
        }
        FileKind::Pam => Severity::Medium,
        FileKind::Preload => Severity::Critical,
        FileKind::Hosts => Severity::Low,
    }
}

fn kind_name(k: FileKind) -> &'static str {
    match k {
        FileKind::Sudoers => "sudoers",
        FileKind::Pam => "pam",
        FileKind::Preload => "ld.so.preload",
        FileKind::Hosts => "hosts",
    }
}

fn diff_files(old: &BTreeMap<String, (FileKind, Vec<String>)>, new: &BTreeMap<String, (FileKind, Vec<String>)>, out: &mut Vec<Event>) {
    let none: Vec<String> = Vec::new();
    let paths: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
    for p in paths {
        let (kind, ol) = old.get(p).map(|(k, l)| (*k, l)).unwrap_or_else(|| (new[p].0, &none));
        let nl = new.get(p).map(|(_, l)| l).unwrap_or(&none);
        if ol == nl && old.contains_key(p) == new.contains_key(p) {
            continue;
        }
        let os: BTreeSet<&String> = ol.iter().collect();
        let ns: BTreeSet<&String> = nl.iter().collect();
        let added: Vec<&String> = ns.difference(&os).copied().collect();
        let removed: Vec<&String> = os.difference(&ns).copied().collect();
        let sev = added
            .iter()
            .map(|l| line_severity(kind, l, true))
            .chain(removed.iter().map(|l| line_severity(kind, l, false)))
            .max()
            .unwrap_or(Severity::Low);
        let what = match (old.contains_key(p), new.contains_key(p)) {
            (false, true) => "created",
            (true, false) => "deleted",
            _ if added.is_empty() && removed.is_empty() => "reordered",
            _ => "changed",
        };
        let mut ev = config(sev, p, kind_name(kind), format!("{} {p} {what}: +{} -{} rules", kind_name(kind), added.len(), removed.len()));
        ev.fields.insert("change".into(), what.into());
        ev.fields.insert("added".into(), json!(added));
        ev.fields.insert("removed".into(), json!(removed));
        if kind == FileKind::Sudoers || kind == FileKind::Preload {
            ev.tags.push("privilege".into());
        }
        out.push(ev);
    }
}

fn sshd_risky(key: &str, v: &str) -> bool {
    let base = key.rsplit('/').next().unwrap_or(key);
    let v = v.to_ascii_lowercase();
    match base {
        "permitrootlogin" => v == "yes",
        "passwordauthentication" | "permitemptypasswords" | "permituserenvironment" | "gatewayports" => v == "yes",
        "authorizedkeysfile" | "authorizedkeyscommand" | "authorizedprincipalscommand" | "forcecommand" => true,
        "pubkeyauthentication" => v == "no",
        "usepam" => v == "no",
        _ => false,
    }
}

fn diff_map(old: &BTreeMap<String, String>, new: &BTreeMap<String, String>) -> Vec<(String, Option<String>, Option<String>)> {
    let keys: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
    keys.into_iter()
        .filter_map(|k| {
            let (o, n) = (old.get(k), new.get(k));
            (o != n).then(|| (k.clone(), o.cloned(), n.cloned()))
        })
        .collect()
}

fn setting_event(path: &str, setting: &str, o: &Option<String>, n: &Option<String>, sev: Severity) -> Event {
    let show = |x: &Option<String>| x.clone().unwrap_or_else(|| "(unset)".into());
    let mut ev = config(sev, path, setting, format!("{path}: {setting} {} → {}", show(o), show(n)));
    ev.fields.insert("old_value".into(), json!(o));
    ev.fields.insert("new_value".into(), json!(n));
    ev
}

fn diff_keys(
    old: &BTreeMap<String, (String, BTreeMap<String, AuthKey>)>,
    new: &BTreeMap<String, (String, BTreeMap<String, AuthKey>)>,
    privacy: &PrivacyPolicy,
    out: &mut Vec<Event>,
) {
    let empty = BTreeMap::new();
    let paths: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
    for p in paths {
        let owner = new.get(p).or_else(|| old.get(p)).map(|(o, _)| o.clone()).unwrap_or_default();
        let ok = old.get(p).map(|(_, k)| k).unwrap_or(&empty);
        let nk = new.get(p).map(|(_, k)| k).unwrap_or(&empty);
        for (fp, k, added) in nk
            .iter()
            .filter(|(f, _)| !ok.contains_key(*f))
            .map(|(f, k)| (f, k, true))
            .chain(ok.iter().filter(|(f, _)| !nk.contains_key(*f)).map(|(f, k)| (f, k, false)))
        {
            let sev = match (added, owner.as_str()) {
                (true, "root") => Severity::High,
                (true, _) => Severity::Medium,
                (false, _) => Severity::Low,
            };
            let verb = if added { "added to" } else { "removed from" };
            let mut ev = config(sev, p, "authorized_keys", format!("SSH key {fp} ({}) {verb} {p}", k.key_type));
            ev.fields.insert("change".into(), if added { "key_added" } else { "key_removed" }.into());
            ev.fields.insert("fingerprint".into(), fp.clone().into());
            ev.fields.insert("key_type".into(), k.key_type.clone().into());
            ev.fields.insert("target_user".into(), owner.clone().into());
            if !k.options.is_empty() {
                ev.fields.insert("key_options".into(), k.options.clone().into());
            }
            if privacy.collect_usernames && !k.comment.is_empty() {
                ev.fields.insert("key_comment".into(), k.comment.clone().into());
            }
            ev.tags.push("persistence".into());
            out.push(ev);
        }
    }
}

/// Diff two snapshots. Sections missing in either (unreadable) are skipped.
pub fn diff(old: &Snapshot, new: &Snapshot, privacy: &PrivacyPolicy) -> Vec<Event> {
    let mut out = Vec::new();
    if let (Some(o), Some(n)) = (&old.users, &new.users) {
        diff_users(o, n, &mut out);
    }
    if let (Some(o), Some(n)) = (&old.groups, &new.groups) {
        diff_groups(o, n, &mut out);
    }
    if let (Some(o), Some(n)) = (&old.shadow, &new.shadow) {
        diff_shadow(o, n, &mut out);
    }
    diff_files(&old.files, &new.files, &mut out);
    if let (Some(o), Some(n)) = (&old.sshd, &new.sshd) {
        for (k, ov, nv) in diff_map(o, n) {
            let sev = if nv.as_deref().is_some_and(|v| sshd_risky(&k, v)) { Severity::High } else { Severity::Medium };
            out.push(setting_event("/etc/ssh/sshd_config", &format!("sshd.{k}"), &ov, &nv, sev));
        }
    }
    diff_keys(&old.keys, &new.keys, privacy, &mut out);
    for (k, ov, nv) in diff_map(&old.sysctl, &new.sysctl) {
        if k.starts_with("net.") && !(old.host_net && new.host_net) {
            continue;
        }
        let weak = WEAKENING.iter().any(|(s, v)| *s == k && nv.as_deref() == Some(*v));
        // A core_pattern pipe runs a program as root on every crash.
        let piped_core = k == "kernel.core_pattern" && nv.as_deref().is_some_and(|v| v.starts_with('|'));
        let sev = if weak || piped_core { Severity::Medium } else { Severity::Low };
        out.push(setting_event("/proc/sys", &format!("sysctl.{k}"), &ov, &nv, sev));
    }
    for (k, ov, nv) in diff_map(&old.mac, &new.mac) {
        let weakened = (k == "selinux.enforcing" && ov.as_deref() == Some("1")) || (k == "apparmor.enabled" && ov.as_deref() == Some("Y"));
        let mut ev = setting_event("/sys/kernel/security", &k, &ov, &nv, if weakened { Severity::High } else { Severity::Low });
        if weakened {
            ev.tags.push("defense_evasion".into());
        }
        out.push(ev);
    }
    out
}

// ---------------------------------------------------------------------------
// Collector
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Config {
    pub interval_secs: u64,
    pub authorized_keys: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config { interval_secs: 60, authorized_keys: true }
    }
}

pub struct SecurityConfig;

#[async_trait]
impl Collector for SecurityConfig {
    fn manifest(&self) -> ModuleManifest {
        let mut m = manifest(
            ID,
            "Security configuration",
            "Semantic diffs of /etc/passwd, /etc/group, /etc/shadow metadata, sudoers, sshd_config, PAM, \
             ld.so.preload, authorized_keys, /etc/hosts, hardening sysctls and SELinux/AppArmor state.",
        );
        m.config_schema = json!({
            "type": "object",
            "properties": {
                "interval_secs": {"type": "integer", "minimum": 5, "maximum": 3600, "default": 60},
                "authorized_keys": {"type": "boolean", "default": true}
            },
            "additionalProperties": false
        });
        m.default_settings = json!({"interval_secs": 60, "authorized_keys": true});
        m.enabled_by_default = true;
        m.capabilities = vec![
            "config.accounts".into(),
            "config.shadow".into(),
            "config.sudoers".into(),
            "config.sshd".into(),
            "config.pam".into(),
            "config.ld_preload".into(),
            "config.authorized_keys".into(),
            "config.hosts".into(),
            "config.sysctl".into(),
            "config.mac".into(),
        ];
        m.permissions = vec!["root (read /etc/shadow, /etc/sudoers, other users' authorized_keys)".into()];
        m.docs = DOCS.into();
        m
    }

    async fn probe(&self, env: &ProbeEnv) -> Vec<Capability> {
        let cfg: Config = parse_settings(&env.settings).unwrap_or_default();
        let iv = cfg.interval_secs;
        let file_cap = |id: &str, path: &str| -> Capability {
            match std::fs::File::open(path) {
                Ok(_) => Capability::supported(id, "polling"),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    Capability::limited(id, "polling", format!("{path} does not exist (changes are reported if it is created)"))
                }
                Err(e) => Capability::unavailable(id, format!("{path}: {e}")).privileged(),
            }
        };
        let root = crate::util::euid() == 0;
        let mut caps = vec![
            file_cap("config.accounts", "/etc/passwd"),
            file_cap("config.shadow", "/etc/shadow"),
            file_cap("config.sudoers", "/etc/sudoers"),
            file_cap("config.sshd", "/etc/ssh/sshd_config"),
            file_cap("config.pam", "/etc/pam.d"),
            file_cap("config.ld_preload", "/etc/ld.so.preload"),
            if !cfg.authorized_keys {
                Capability::unavailable("config.authorized_keys", "disabled by configuration")
            } else if root {
                Capability::supported("config.authorized_keys", "polling")
            } else {
                Capability::limited("config.authorized_keys", "polling", "not root: only readable home directories are checked")
                    .privileged()
            },
            file_cap("config.hosts", "/etc/hosts"),
            match network_namespace() {
                Ok(()) => Capability::supported("config.sysctl", "procfs"),
                Err(e) => Capability::limited("config.sysctl", "procfs", format!("net.* settings are not checked: {e}")),
            },
            Capability::supported("config.mac", "sysfs"),
        ];
        for c in &mut caps {
            if c.status == ilios_core::CapabilityStatus::Supported {
                *c = Capability {
                    status: ilios_core::CapabilityStatus::Limited,
                    detail: format!("polled every {iv}s; the change is reported, not the process that made it"),
                    ..c.clone()
                };
            }
        }
        caps
    }

    async fn run(&self, ctx: CollectorContext) -> Result<(), CollectorError> {
        let cfg: Config = parse_settings(&ctx.settings)?;
        let sf = StateFile::new(&ctx.state_dir, "security-config.json");
        let mut prev: Option<Snapshot> = sf.load();
        let interval = Duration::from_secs(cfg.interval_secs.clamp(5, 3600));
        ctx.health.healthy();
        loop {
            let c = cfg.clone();
            let snap = tokio::task::spawn_blocking(move || take_snapshot(&c)).await.map_err(CollectorError::other)?;
            if let Some(p) = &prev {
                for ev in diff(p, &snap, &ctx.privacy) {
                    ctx.sink.emit(ev).await?;
                }
            }
            if prev.as_ref() != Some(&snap)
                && let Err(e) = sf.save(&snap)
            {
                ctx.health.error(format!("cannot persist configuration baseline: {e}"));
            }
            prev = Some(snap);
            if !sleep_or_cancel(&ctx.cancel, interval).await {
                return Ok(());
            }
        }
    }
}

const DOCS: &str = r#"# linux.security_config

Takes a snapshot every `interval_secs` (default 60 s) and diffs it with the
previous one; the baseline is persisted (mode 0600), so changes made while the
agent was stopped are reported at the next start. The first run only records
the baseline.

| Source | Events |
|--------|--------|
| `/etc/passwd` | `user_create` (uid 0 → **critical**, tag `uid0_account`), `user_delete`, `user_modify` (uid/gid/home/shell; uid → 0 critical) |
| `/etc/group` | `group_create`, `group_delete`, `group_modify`, `group_member_add` (privileged group → high), `group_member_remove` |
| `/etc/shadow` | **metadata only, the hash is never read into events or state**: `password_change` (last-change day moved), `user_modify` with `change` = `locked`/`unlocked`/`ageing`/`empty_password` (high) |
| `/etc/sudoers`, `/etc/sudoers.d/*` | `config_change` with `fields.added` / `removed` rules (NOPASSWD / !authenticate → high) |
| `/etc/ssh/sshd_config` (+ `Include`, `Match`) | `config_change` per effective option (`sshd.<option>`, old/new value; PermitRootLogin yes, PasswordAuthentication yes, AuthorizedKeysCommand … → high) |
| `/etc/pam.d/*` | `config_change` with rule lines (pam_exec, auth pam_permit, nullok → high) |
| `/etc/ld.so.preload` | `config_change` (added entries → **critical**) |
| `~/.ssh/authorized_keys{,2}` of all users | `config_change` `key_added` / `key_removed` with SHA256 fingerprint, key type, options (root → high); the key comment only with `collect_usernames` |
| `/etc/hosts` | `config_change` |
| hardening sysctls | `config_change` `sysctl.<name>` (weakening values → medium) |
| SELinux / AppArmor | `config_change` (`selinux.enforcing`, `apparmor.enabled`, profile counts; disabling → high) |

Sections that are not readable (e.g. `/etc/shadow` without root) are skipped
and their capability is reported `unavailable`. Account changes made through
the standard tools are also reported in real time by `linux.journald`
(useradd/usermod/… log records); this module is the tamper-proof
cross-check that also catches direct file edits."#;

#[cfg(test)]
mod tests {
    use super::*;

    fn snap() -> Snapshot {
        Snapshot {
            users: Some(parse_passwd(
                "root:x:0:0:root:/root:/bin/bash\nbob:x:1001:1001:Bob,,,:/home/bob:/bin/bash\nsvc:x:998:998::/var/lib/svc:/usr/sbin/nologin\n",
            )),
            groups: Some(parse_group("root:x:0:\nsudo:x:27:alice\nbob:x:1001:\n")),
            shadow: Some(parse_shadow("root:$y$j9T$abc$def:19800:0:99999:7:::\nbob:!$y$xyz:19800:0:99999:7:::\nsvc:*:19000:::::: \n")),
            ..Default::default()
        }
    }

    #[test]
    fn parsers() {
        let s = snap();
        assert_eq!(s.users.as_ref().unwrap()["bob"].uid, 1001);
        assert!(s.groups.as_ref().unwrap()["sudo"].members.contains("alice"));
        let sh = s.shadow.as_ref().unwrap();
        assert!(sh["bob"].locked && !sh["root"].locked);
        assert_eq!(sh["root"].last_change, Some(19800));
        let state = serde_json::to_string(&s).unwrap();
        assert!(!state.contains("$y$"), "hashes never stored");
    }

    #[test]
    fn account_diffs() {
        let a = snap();
        let mut b = snap();
        let users = b.users.as_mut().unwrap();
        users.insert("toor".into(), PwEntry { uid: 0, gid: 0, home: "/root".into(), shell: "/bin/sh".into() });
        users.remove("bob");
        users.get_mut("svc").unwrap().shell = "/bin/bash".into();
        let groups = b.groups.as_mut().unwrap();
        groups.get_mut("sudo").unwrap().members.insert("eve".into());
        groups.insert("devs".into(), GrEntry { gid: 1500, members: BTreeSet::new() });
        let sh = b.shadow.as_mut().unwrap();
        sh.get_mut("root").unwrap().last_change = Some(19900);
        sh.get_mut("svc").unwrap().locked = false;
        sh.get_mut("svc").unwrap().empty = true;
        let evs = diff(&a, &b, &PrivacyPolicy::default());
        let get =
            |act: &str, u: &str| evs.iter().find(|e| e.action == act && e.fields.get("target_user").and_then(|v| v.as_str()) == Some(u));
        assert_eq!(get("user_create", "toor").unwrap().severity, Severity::Critical);
        assert!(get("user_delete", "bob").is_some());
        assert_eq!(get("user_modify", "svc").unwrap().severity, Severity::Medium, "nologin → login shell");
        assert!(
            evs.iter().any(|e| e.fields.get("change").and_then(|c| c.as_str()) == Some("empty_password") && e.severity == Severity::High),
            "empty password"
        );
        assert_eq!(get("group_member_add", "eve").unwrap().severity, Severity::High);
        assert!(evs.iter().any(|e| e.action == "group_create" && e.fields["group"] == "devs"));
        assert!(get("password_change", "root").is_some());
        assert!(evs.iter().any(|e| e.fields.get("change").and_then(|c| c.as_str()) == Some("unlocked")));
    }

    #[test]
    fn line_files() {
        let l = logical_lines(
            "# comment\nDefaults env_reset\n%sudo ALL=(ALL:ALL) ALL # trailing\nCmnd_Alias X = /bin/a, \\\n   /bin/b\n#includedir /etc/sudoers.d\n",
            true,
        );
        assert_eq!(l, vec!["Defaults env_reset", "%sudo ALL=(ALL:ALL) ALL", "Cmnd_Alias X = /bin/a, /bin/b", "#includedir /etc/sudoers.d"]);
        let mut a = Snapshot::default();
        a.files.insert("/etc/sudoers.d/x".into(), (FileKind::Sudoers, vec!["%sudo ALL=(ALL) ALL".into()]));
        let mut b = a.clone();
        b.files.get_mut("/etc/sudoers.d/x").unwrap().1.push("bob ALL=(ALL) NOPASSWD: ALL".into());
        b.files.insert("/etc/ld.so.preload".into(), (FileKind::Preload, vec!["/lib/libevil.so".into()]));
        let evs = diff(&a, &b, &PrivacyPolicy::default());
        let s = evs.iter().find(|e| e.fields["setting"] == "sudoers").unwrap();
        assert_eq!(s.severity, Severity::High);
        assert_eq!(s.fields["added"], json!(["bob ALL=(ALL) NOPASSWD: ALL"]));
        let p = evs.iter().find(|e| e.fields["setting"] == "ld.so.preload").unwrap();
        assert_eq!((p.severity, p.fields["change"].as_str().unwrap()), (Severity::Critical, "created"));
    }

    #[test]
    fn sshd_semantics() {
        let inc = |p: &str| -> Vec<(String, String)> {
            if p.contains("sshd_config.d") {
                vec![("/etc/ssh/sshd_config.d/50-cloud.conf".into(), "PasswordAuthentication yes\n".into())]
            } else {
                vec![]
            }
        };
        let text = "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin prohibit-password\nPasswordAuthentication no\nAllowUsers alice\nAllowUsers bob\nMatch User backup\n  ForceCommand /usr/bin/rrsync\n";
        let m = effective_sshd(parse_sshd(text, &inc, 0));
        assert_eq!(m["passwordauthentication"], "yes", "first value (from include) wins");
        assert_eq!(m["allowusers"], "alice, bob");
        assert_eq!(m["match User backup/forcecommand"], "/usr/bin/rrsync");
        let mut b = m.clone();
        b.insert("permitrootlogin".into(), "yes".into());
        let a = Snapshot { sshd: Some(m), ..Default::default() };
        let bs = Snapshot { sshd: Some(b), ..Default::default() };
        let evs = diff(&a, &bs, &PrivacyPolicy::default());
        assert_eq!(evs.len(), 1);
        assert_eq!((evs[0].severity, evs[0].fields["setting"].as_str().unwrap()), (Severity::High, "sshd.permitrootlogin"));
    }

    #[test]
    fn authorized_keys() {
        // ssh-ed25519 key (public test vector)
        let k = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
        let text =
            format!("# keys\nssh-ed25519 {k} alice@laptop\ncommand=\"/usr/bin/backup --x\",no-pty ssh-ed25519 {k} backup key\ngarbage\n");
        let keys = parse_authorized_keys(&text);
        assert_eq!(keys.len(), 1, "same blob → same fingerprint");
        let (fp, key) = keys.iter().next().unwrap();
        assert!(fp.starts_with("SHA256:") && !fp.ends_with('='));
        assert_eq!(key.key_type, "ssh-ed25519");
        let mut a = Snapshot::default();
        a.keys.insert("/root/.ssh/authorized_keys".into(), ("root".into(), BTreeMap::new()));
        let mut b = a.clone();
        b.keys.get_mut("/root/.ssh/authorized_keys").unwrap().1 = keys.clone();
        let p = PrivacyPolicy { collect_usernames: false, ..Default::default() };
        let evs = diff(&a, &b, &p);
        assert_eq!(evs[0].severity, Severity::High);
        assert_eq!(evs[0].fields["change"], "key_added");
        assert!(!evs[0].fields.contains_key("key_comment"));
    }

    #[test]
    fn net_sysctls_of_another_namespace_are_not_compared() {
        let p = PrivacyPolicy::default();
        let snap = |v: &str, host_net| Snapshot {
            sysctl: [("net.ipv4.ip_forward".to_string(), v.to_string())].into(),
            host_net,
            ..Default::default()
        };
        // State written by a helper that ran with PrivateNetwork=yes.
        let old: Snapshot =
            serde_json::from_value(json!({"files": {}, "keys": {}, "sysctl": {"net.ipv4.ip_forward": "0"}, "mac": {}})).unwrap();
        assert!(diff(&old, &snap("1", true), &p).is_empty(), "the upgrade is not a change on the host");
        assert_eq!(diff(&snap("0", true), &snap("1", true), &p).len(), 1);
    }

    #[test]
    fn sysctl_and_mac() {
        let mut a = Snapshot::default();
        a.sysctl.insert("kernel.randomize_va_space".into(), "2".into());
        a.mac.insert("apparmor.enabled".into(), "Y".into());
        let mut b = a.clone();
        b.sysctl.insert("kernel.randomize_va_space".into(), "0".into());
        b.mac.insert("apparmor.enabled".into(), "N".into());
        let evs = diff(&a, &b, &PrivacyPolicy::default());
        assert_eq!(evs.len(), 2);
        assert_eq!(evs[0].severity, Severity::Medium);
        assert_eq!(evs[1].severity, Severity::High);
    }

    #[test]
    fn live_snapshot_is_readable() {
        let s = take_snapshot(&Config::default());
        assert!(s.users.as_ref().is_some_and(|u| u.contains_key("root")));
        assert!(!s.sysctl.is_empty());
    }
}
