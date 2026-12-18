//! `windows.accounts` — local users and local group membership via the
//! NetApi (NetUserEnum / NetLocalGroupEnum / NetLocalGroupGetMembers), with
//! diffing into user_create / user_delete / user_modify / password_change /
//! group_member_add / group_member_remove.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use async_trait::async_trait;
use ilios_core::{Capability, Collector, CollectorContext, CollectorError, Event, EventCategory, ModuleManifest, ProbeEnv, Severity};
use serde::{Deserialize, Serialize};
use serde_json::json;
use windows::Win32::NetworkManagement::NetManagement::{
    FILTER_NORMAL_ACCOUNT, LOCALGROUP_INFO_1, LOCALGROUP_MEMBERS_INFO_2, MAX_PREFERRED_LENGTH, NetApiBufferFree, NetLocalGroupEnum,
    NetLocalGroupGetMembers, NetUserEnum, USER_INFO_3, USER_INFO_20,
};
use windows::Win32::Security::{LookupAccountNameW, PSID, SID_NAME_USE};
use windows::core::{PCWSTR, PWSTR};

use crate::util::{self, Change, from_pwstr, wide, win32_error_text};

pub(crate) const ID: &str = "windows.accounts";
const STATE_FILE: &str = "accounts_baseline.json";

const UF_ACCOUNTDISABLE: u32 = 0x2;
const UF_LOCKOUT: u32 = 0x10;
const UF_PASSWD_NOTREQD: u32 = 0x20;
const UF_DONT_EXPIRE_PASSWD: u32 = 0x10000;

/// A local user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub(crate) struct User {
    pub name: String,
    pub rid: u32,
    pub full_name: Option<String>,
    pub comment: Option<String>,
    pub disabled: bool,
    pub locked_out: bool,
    pub password_not_required: bool,
    pub password_never_expires: bool,
    /// Only with level 3 (`None` when not readable).
    pub privilege: Option<String>,
    /// Seconds since the last password change (level 3 only; not compared directly).
    #[serde(default)]
    pub password_age: Option<u32>,
}

/// A local group and its members (`DOMAIN\name` → SID).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub(crate) struct Group {
    pub name: String,
    pub sid: Option<String>,
    pub members: BTreeMap<String, String>,
    pub members_readable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub(crate) struct Accounts {
    /// Keyed by RID.
    pub users: BTreeMap<u32, User>,
    /// Keyed by lower-cased group name.
    pub groups: BTreeMap<String, Group>,
    #[serde(default)]
    pub user_level: u32,
}

/// Call a NetApi enumeration function until all records were read.
///
/// `call(buf, read, total, resume)` must forward to the API.
fn net_enum<T: Copy>(
    mut call: impl FnMut(*mut *mut u8, &mut u32, &mut u32, &mut usize) -> u32,
    mut each: impl FnMut(&T),
) -> Result<(), u32> {
    let mut resume = 0usize;
    loop {
        let mut buf: *mut u8 = std::ptr::null_mut();
        let (mut read, mut total) = (0u32, 0u32);
        let rc = call(&mut buf, &mut read, &mut total, &mut resume);
        if !buf.is_null() {
            if rc == 0 || rc == 234 {
                // SAFETY: the API returned `read` records of type T in `buf`.
                let recs = unsafe { std::slice::from_raw_parts(buf as *const T, read as usize) };
                recs.iter().for_each(&mut each);
            }
            // SAFETY: buffer allocated by the NetApi.
            unsafe {
                NetApiBufferFree(Some(buf as *const _));
            }
        }
        match rc {
            0 => return Ok(()),
            234 if read > 0 => continue, // ERROR_MORE_DATA
            c => return Err(c),
        }
    }
}

fn s(p: PWSTR) -> Option<String> {
    // SAFETY: NetApi string pointers are NUL-terminated and live until the buffer is freed.
    Some(unsafe { from_pwstr(p) }).filter(|x| !x.is_empty())
}

fn user_from(name: Option<String>, rid: u32, flags: u32, full: Option<String>, comment: Option<String>) -> User {
    User {
        name: name.unwrap_or_default(),
        rid,
        full_name: full,
        comment,
        disabled: flags & UF_ACCOUNTDISABLE != 0,
        locked_out: flags & UF_LOCKOUT != 0,
        password_not_required: flags & UF_PASSWD_NOTREQD != 0,
        password_never_expires: flags & UF_DONT_EXPIRE_PASSWD != 0,
        privilege: None,
        password_age: None,
    }
}

fn users() -> Result<(BTreeMap<u32, User>, u32), u32> {
    let mut out = BTreeMap::new();
    // SAFETY (closures): local server, valid out pointers.
    let l3 = net_enum::<USER_INFO_3>(
        |b, r, t, h| {
            let mut h32 = *h as u32;
            let rc = unsafe { NetUserEnum(PCWSTR::null(), 3, FILTER_NORMAL_ACCOUNT, b, MAX_PREFERRED_LENGTH, r, t, Some(&mut h32)) };
            *h = h32 as usize;
            rc
        },
        |u| {
            let mut x = user_from(s(u.usri3_name), u.usri3_user_id, u.usri3_flags.0, s(u.usri3_full_name), s(u.usri3_comment));
            x.privilege = Some(
                match u.usri3_priv.0 {
                    0 => "guest",
                    1 => "user",
                    2 => "admin",
                    _ => "unknown",
                }
                .to_string(),
            );
            x.password_age = Some(u.usri3_password_age);
            out.insert(x.rid, x);
        },
    );
    if l3.is_ok() {
        return Ok((out, 3));
    }
    out.clear();
    net_enum::<USER_INFO_20>(
        |b, r, t, h| {
            let mut h32 = *h as u32;
            let rc = unsafe { NetUserEnum(PCWSTR::null(), 20, FILTER_NORMAL_ACCOUNT, b, MAX_PREFERRED_LENGTH, r, t, Some(&mut h32)) };
            *h = h32 as usize;
            rc
        },
        |u| {
            let x = user_from(s(u.usri20_name), u.usri20_user_id, u.usri20_flags.0, s(u.usri20_full_name), s(u.usri20_comment));
            out.insert(x.rid, x);
        },
    )?;
    Ok((out, 20))
}

fn name_to_sid(name: &str) -> Option<String> {
    let w = wide(name);
    let mut sid = vec![0u64; 16];
    let mut cb = (sid.len() * 8) as u32;
    let mut dom = vec![0u16; 256];
    let mut cch = dom.len() as u32;
    let mut use_ = SID_NAME_USE::default();
    // SAFETY: buffers valid for the given sizes.
    unsafe {
        LookupAccountNameW(
            PCWSTR::null(),
            PCWSTR(w.as_ptr()),
            Some(PSID(sid.as_mut_ptr() as _)),
            &mut cb,
            Some(PWSTR(dom.as_mut_ptr())),
            &mut cch,
            &mut use_,
        )
    }
    .ok()?;
    crate::host::sid_to_string(PSID(sid.as_mut_ptr() as _))
}

fn groups() -> Result<BTreeMap<String, Group>, u32> {
    let mut names = Vec::new();
    // SAFETY: local server, valid out pointers.
    net_enum::<LOCALGROUP_INFO_1>(
        |b, r, t, h| unsafe { NetLocalGroupEnum(PCWSTR::null(), 1, b, MAX_PREFERRED_LENGTH, r, t, Some(h)) },
        |g| names.extend(s(g.lgrpi1_name)),
    )?;
    let mut out = BTreeMap::new();
    for name in names {
        let w = wide(&name);
        let mut members = BTreeMap::new();
        let res = net_enum::<LOCALGROUP_MEMBERS_INFO_2>(
            // SAFETY: NUL-terminated group name; valid out pointers.
            |b, r, t, h| unsafe { NetLocalGroupGetMembers(PCWSTR::null(), PCWSTR(w.as_ptr()), 2, b, MAX_PREFERRED_LENGTH, r, t, Some(h)) },
            |m| {
                let sid = crate::host::sid_to_string(m.lgrmi2_sid).unwrap_or_default();
                let n = s(m.lgrmi2_domainandname).unwrap_or_else(|| sid.clone());
                members.insert(n, sid);
            },
        );
        out.insert(name.to_lowercase(), Group { sid: name_to_sid(&name), name, members, members_readable: res.is_ok() });
    }
    Ok(out)
}

/// Read users and groups (blocking).
pub(crate) fn read_accounts() -> Result<Accounts, String> {
    let (users, user_level) = users().map_err(|c| format!("NetUserEnum: {}", win32_error_text(c)))?;
    let groups = groups().map_err(|c| format!("NetLocalGroupEnum: {}", win32_error_text(c)))?;
    Ok(Accounts { users, groups, user_level })
}

/// Severity of membership changes for well-known privileged aliases.
fn group_severity(sid: Option<&str>) -> (Severity, bool) {
    match sid.unwrap_or_default() {
        "S-1-5-32-544" => (Severity::High, true), // Administrators
        "S-1-5-32-551" | "S-1-5-32-555" | "S-1-5-32-580" | "S-1-5-32-578" | "S-1-5-32-548" | "S-1-5-32-549" => (Severity::High, true), // Backup Ops, RDP, Remote Mgmt, Hyper-V Admins, Account Ops, Server Ops
        "S-1-5-32-573" | "S-1-5-32-562" | "S-1-5-32-559" => (Severity::Medium, true), // Event Log Readers, DCOM users, Perf Log Users
        _ => (Severity::Low, false),
    }
}

fn user_event(u: &User, action: &str, sev: Severity) -> Event {
    let mut ev = util::event(ID, EventCategory::Account, action, "polling", "netapi")
        .severity(sev)
        .field("target_user", u.name.clone())
        .field("rid", u.rid)
        .field("disabled", u.disabled)
        .field("password_never_expires", u.password_never_expires)
        .field("password_not_required", u.password_not_required);
    if let Some(p) = &u.privilege {
        ev = ev.field("privilege", p.clone());
    }
    ev
}

/// Diff two account snapshots.
pub(crate) fn diff_events(old: &Accounts, new: &Accounts, live: bool, now_elapsed_secs: u64) -> Vec<Event> {
    let mut out = Vec::new();
    for (_, c) in util::diff_maps(&old.users, &new.users) {
        match c {
            Change::Added(u) if live => {
                out.push(user_event(u, "user_create", Severity::Medium).message(format!("Local user created: {}", u.name)))
            }
            Change::Removed(u) if live => {
                out.push(user_event(u, "user_delete", Severity::Medium).message(format!("Local user deleted: {}", u.name)))
            }
            Change::Changed { old: o, new: n } => {
                // Password change: age dropped compared to the expected age.
                if let (Some(a), Some(b)) = (o.password_age, n.password_age)
                    && (b as u64) + 5 < (a as u64) + now_elapsed_secs
                    && live
                {
                    out.push(user_event(n, "password_change", Severity::Low).message(format!("Password changed for {}", n.name)));
                }
                let mut changed = Vec::new();
                for (k, d) in [
                    ("name", o.name != n.name),
                    ("disabled", o.disabled != n.disabled),
                    ("locked_out", o.locked_out != n.locked_out),
                    ("password_never_expires", o.password_never_expires != n.password_never_expires),
                    ("password_not_required", o.password_not_required != n.password_not_required),
                    ("full_name", o.full_name != n.full_name),
                    ("comment", o.comment != n.comment),
                    ("privilege", o.privilege.is_some() && n.privilege.is_some() && o.privilege != n.privilege),
                ] {
                    if d {
                        changed.push(k);
                    }
                }
                // When deferring, Security 4722/4725/4738/4740/4781 cover these.
                if changed.is_empty() || !live {
                    continue;
                }
                let mut sev = Severity::Low;
                if (changed.contains(&"disabled") && !n.disabled) || changed.contains(&"password_not_required") && n.password_not_required {
                    sev = Severity::Medium;
                }
                if changed.contains(&"locked_out") && n.locked_out {
                    sev = Severity::Medium;
                }
                let mut ev = user_event(n, "user_modify", sev)
                    .message(format!("Local user {} modified: {}", n.name, changed.join(", ")))
                    .field("changed", changed.clone());
                if changed.contains(&"name") {
                    ev = ev.field("old_name", o.name.clone());
                }
                out.push(ev);
            }
            _ => {}
        }
    }
    if !live {
        return out;
    }
    for (key, g) in &new.groups {
        let Some(og) = old.groups.get(key) else {
            out.push(
                util::event(ID, EventCategory::Account, "group_create", "polling", "netapi")
                    .severity(Severity::Low)
                    .field("group", g.name.clone())
                    .message(format!("Local group created: {}", g.name)),
            );
            continue;
        };
        if !(og.members_readable && g.members_readable) {
            continue;
        }
        let (sev, privileged) = group_severity(g.sid.as_deref());
        let o: BTreeSet<_> = og.members.keys().collect();
        let n: BTreeSet<_> = g.members.keys().collect();
        for (set, action, verb) in
            [(n.difference(&o), "group_member_add", "added to"), (o.difference(&n), "group_member_remove", "removed from")]
        {
            for m in set {
                let sid = g.members.get(*m).or_else(|| og.members.get(*m)).cloned();
                let sev = if action == "group_member_remove" && sev == Severity::High { Severity::Medium } else { sev };
                let mut ev = util::event(ID, EventCategory::Account, action, "polling", "netapi")
                    .severity(sev)
                    .field("group", g.name.clone())
                    .field("group_sid", g.sid.clone())
                    .field("member", (*m).clone())
                    .field("member_sid", sid)
                    .message(format!("{m} {verb} local group {}", g.name));
                if privileged {
                    ev = ev.tag("privileged_group");
                }
                out.push(ev);
            }
        }
    }
    for (key, g) in &old.groups {
        if !new.groups.contains_key(key) {
            out.push(
                util::event(ID, EventCategory::Account, "group_delete", "polling", "netapi")
                    .severity(Severity::Low)
                    .field("group", g.name.clone())
                    .message(format!("Local group deleted: {}", g.name)),
            );
        }
    }
    out
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    interval_secs: u64,
    /// Leave changes to Security 4720-4767 (windows.eventlog) when the
    /// Security log is readable.
    defer_to_eventlog: bool,
}

fn default_settings() -> serde_json::Value {
    json!({ "interval_secs": 60, "defer_to_eventlog": true })
}

const DOCS: &str = r#"# windows.accounts

Reads local users (`NetUserEnum`) and local groups with their members
(`NetLocalGroupEnum`, `NetLocalGroupGetMembers`) every `interval_secs` and
emits `user_create`, `user_delete`, `user_modify` (`fields.changed`: name,
disabled, locked_out, password_never_expires, password_not_required,
full_name, comment, privilege), `password_change`, `group_create`,
`group_delete`, `group_member_add` and `group_member_remove`. Groups are
identified by SID so privileged aliases are recognised in every language:
changes to Administrators, Remote Desktop Users, Backup Operators, Remote
Management Users, Hyper-V Administrators are `high` (tag `privileged_group`).

* Works without elevation (local NetApi calls are allowed for users).
  `password_change` needs user info level 3, which is usually readable; if
  only level 20 is available it is reported as `limited`.
* **Duplicates:** with `defer_to_eventlog = true` (default) live changes are
  left to the Security log (4720-4767 via `windows.eventlog`) whenever it is
  readable (Administrator / LocalSystem / Event Log Readers); changes found at
  start-up are always reported. Polling misses accounts created and deleted
  between two polls.
"#;

/// Local account polling monitor.
#[derive(Debug, Default)]
pub struct AccountsCollector;

#[async_trait]
impl Collector for AccountsCollector {
    fn manifest(&self) -> ModuleManifest {
        util::manifest(util::ManifestSpec {
            id: ID,
            name: "Windows local accounts",
            description: "Local users and group membership with change detection (privileged groups resolved by SID).",
            schema: json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "interval_secs": { "type": "integer", "minimum": 5, "maximum": 86400 },
                    "defer_to_eventlog": { "type": "boolean" }
                }
            }),
            defaults: default_settings(),
            enabled_by_default: true,
            capabilities: &["account.inventory", "account.changes", "account.group_membership"],
            permissions: &["netapi:local read"],
            docs: DOCS,
        })
    }

    async fn probe(&self, env: &ProbeEnv) -> Vec<Capability> {
        let s: Settings = match util::parse_settings(&default_settings(), &env.settings) {
            Ok(s) => s,
            Err(e) => return vec![Capability::unavailable("account.inventory", e.to_string())],
        };
        match tokio::task::spawn_blocking(read_accounts).await {
            Ok(Ok(a)) => {
                let unreadable = a.groups.values().filter(|g| !g.members_readable).count();
                let poll = format!("polling every {} s; changes reverted between polls are missed", s.interval_secs);
                vec![
                    Capability::supported("account.inventory", "netapi"),
                    if a.user_level == 3 {
                        Capability::limited("account.changes", "polling", poll.clone())
                    } else {
                        Capability::limited(
                            "account.changes",
                            "polling",
                            format!("{poll}; password changes not detectable (user info level 3 not readable)"),
                        )
                    },
                    if unreadable == 0 {
                        Capability::limited("account.group_membership", "polling", poll)
                    } else {
                        Capability::limited(
                            "account.group_membership",
                            "polling",
                            format!("{poll}; members of {unreadable} groups not readable"),
                        )
                    },
                ]
            }
            Ok(Err(e)) => vec![Capability::unavailable("account.inventory", e)],
            Err(e) => vec![Capability::unavailable("account.inventory", e.to_string())],
        }
    }

    async fn run(&self, ctx: CollectorContext) -> Result<(), CollectorError> {
        let s: Settings = util::parse_settings(&default_settings(), &ctx.settings)?;
        let interval = Duration::from_secs(s.interval_secs.max(5));
        let mut prev: Option<(Accounts, std::time::Instant)> =
            util::load_state::<Accounts>(&ctx.state_dir, STATE_FILE).map(|a| (a, std::time::Instant::now()));
        let mut startup = true;
        loop {
            let defer =
                s.defer_to_eventlog && tokio::task::spawn_blocking(|| crate::eventlog::channel_readable("Security")).await.unwrap_or(false);
            match tokio::task::spawn_blocking(read_accounts).await.map_err(CollectorError::other)? {
                Ok(acc) => {
                    if let Some((old, at)) = &prev {
                        // At start-up the elapsed time since the baseline is unknown:
                        // password changes are then judged against a zero interval.
                        let elapsed = if startup { 0 } else { at.elapsed().as_secs() };
                        for ev in diff_events(old, &acc, startup || !defer, elapsed) {
                            let ev = if startup { ev.field("detected_at_startup", true) } else { ev };
                            ctx.sink.emit(ev).await?;
                        }
                    }
                    if prev.as_ref().map(|p| &p.0) != Some(&acc)
                        && let Err(e) = util::save_state(&ctx.state_dir, STATE_FILE, &acc)
                    {
                        ctx.health.error(format!("cannot persist baseline: {e}"));
                    }
                    prev = Some((acc, std::time::Instant::now()));
                    startup = false;
                    ctx.health.healthy();
                }
                Err(e) => ctx.health.error(e),
            }
            if util::sleep_or_cancel(&ctx.cancel, interval).await {
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn acc() -> Accounts {
        let mut a = Accounts::default();
        a.users.insert(
            1001,
            User { name: "alice".into(), rid: 1001, password_age: Some(1000), privilege: Some("admin".into()), ..Default::default() },
        );
        let mut admins =
            Group { name: "Administratorzy".into(), sid: Some("S-1-5-32-544".into()), members_readable: true, ..Default::default() };
        admins.members.insert(r"WIN-TEST01\alice".into(), "S-1-5-21-1111111111-2222222222-3333333333-1001".into());
        a.groups.insert("administratorzy".into(), admins);
        a
    }

    #[test]
    fn diff_users_and_privileged_group_by_sid() {
        let old = acc();
        let mut new = acc();
        new.users.insert(1002, User { name: "bob".into(), rid: 1002, ..Default::default() });
        new.users.get_mut(&1001).unwrap().disabled = true;
        new.groups
            .get_mut("administratorzy")
            .unwrap()
            .members
            .insert(r"WIN-TEST01\bob".into(), "S-1-5-21-1111111111-2222222222-3333333333-1002".into());
        let evs = diff_events(&old, &new, true, 60);
        let acts: Vec<_> = evs.iter().map(|e| e.action.as_str()).collect();
        assert!(acts.contains(&"user_create"));
        assert!(acts.contains(&"user_modify"));
        let add = evs.iter().find(|e| e.action == "group_member_add").unwrap();
        assert_eq!(add.severity, Severity::High, "Administrators recognised by SID, not by localized name");
        assert!(add.tags.contains(&"privileged_group".to_string()));
        // deferred: only start-up style reporting is suppressed
        assert!(diff_events(&old, &new, false, 60).is_empty());
    }

    #[test]
    fn password_change_from_age_drop() {
        let old = acc();
        let mut new = acc();
        new.users.get_mut(&1001).unwrap().password_age = Some(3);
        let evs = diff_events(&old, &new, true, 60);
        assert!(evs.iter().any(|e| e.action == "password_change"));
        let mut aged = acc();
        aged.users.get_mut(&1001).unwrap().password_age = Some(1060);
        assert!(diff_events(&old, &aged, true, 60).is_empty(), "normal ageing is not a change");
    }

    #[test]
    fn live_read() {
        let a = read_accounts().unwrap();
        assert!(!a.users.is_empty());
        let admins = a.groups.values().find(|g| g.sid.as_deref() == Some("S-1-5-32-544")).expect("Administrators alias");
        assert!(admins.members_readable);
    }
}
