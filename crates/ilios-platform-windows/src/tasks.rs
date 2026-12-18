//! `windows.scheduled_tasks` — Task Scheduler COM enumeration with diffing
//! (task_create / task_modify / task_delete).

use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;
use ilios_core::{Capability, Collector, CollectorContext, CollectorError, Event, EventCategory, ModuleManifest, ProbeEnv, Severity};
use serde::{Deserialize, Serialize};
use serde_json::json;
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
use windows::Win32::System::TaskScheduler::{ITaskFolder, ITaskService, TaskScheduler};
use windows::core::BSTR;

use crate::com::{Var, bstr, with_com};
use crate::eventlog::normalize::suspicious_command;
use crate::util::{self, Change};

pub(crate) const ID: &str = "windows.scheduled_tasks";
const STATE_FILE: &str = "tasks_baseline.json";
const TASK_ENUM_HIDDEN: i32 = 1;

/// One registered task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub(crate) struct Task {
    pub path: String,
    pub enabled: bool,
    pub author: Option<String>,
    pub run_as: Option<String>,
    pub run_level: Option<String>,
    pub hidden: bool,
    pub actions: Vec<String>,
    pub triggers: Vec<String>,
    /// Hash of the definition XML (detects any other modification).
    pub xml_hash: u64,
}

/// Enumeration result: tasks plus what could not be read.
#[derive(Debug, Default)]
pub(crate) struct Inventory {
    pub tasks: BTreeMap<String, Task>,
    pub unreadable_folders: Vec<String>,
    pub unreadable_tasks: usize,
}

fn fnv(s: &str) -> u64 {
    s.bytes().fold(0xcbf29ce484222325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100000001b3))
}

/// Parse the parts of a task definition we report.
pub(crate) fn parse_task_xml(path: &str, xml: &str, enabled: bool) -> Task {
    let mut t = Task { path: path.to_string(), enabled, xml_hash: fnv(xml), ..Default::default() };
    let Ok(doc) = roxmltree::Document::parse(xml) else { return t };
    let child_text = |n: roxmltree::Node, name: &str| {
        n.children().find(|c| c.has_tag_name(name)).and_then(|c| c.text()).map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
    };
    for n in doc.descendants() {
        match n.tag_name().name() {
            "Author" if n.parent().is_some_and(|p| p.has_tag_name("RegistrationInfo")) => t.author = n.text().map(str::to_string),
            "Principal" => {
                t.run_as = child_text(n, "UserId").or_else(|| child_text(n, "GroupId"));
                t.run_level = child_text(n, "RunLevel");
            }
            "Hidden" if n.parent().is_some_and(|p| p.has_tag_name("Settings")) => t.hidden = n.text() == Some("true"),
            "Exec" if n.parent().is_some_and(|p| p.has_tag_name("Actions")) => {
                let cmd = child_text(n, "Command").unwrap_or_default();
                let args = child_text(n, "Arguments");
                t.actions.push(match args {
                    Some(a) => format!("{cmd} {a}"),
                    None => cmd,
                });
            }
            "ComHandler" => t.actions.push(format!("com:{}", child_text(n, "ClassId").unwrap_or_default())),
            "SendEmail" | "ShowMessage" if n.parent().is_some_and(|p| p.has_tag_name("Actions")) => {
                t.actions.push(n.tag_name().name().to_string())
            }
            _ => {}
        }
        if n.parent().is_some_and(|p| p.has_tag_name("Triggers")) && n.is_element() {
            t.triggers.push(n.tag_name().name().to_string());
        }
    }
    t
}

fn walk(folder: &ITaskFolder, inv: &mut Inventory, depth: u32) {
    // SAFETY (all COM calls below): valid interface pointers owned by the
    // windows crate wrappers, called on a COM-initialised thread.
    let path = unsafe { folder.Path() }.map(|b| bstr(&b)).unwrap_or_default();
    match unsafe { folder.GetTasks(TASK_ENUM_HIDDEN) } {
        Ok(coll) => {
            let n = unsafe { coll.Count() }.unwrap_or(0);
            for i in 1..=n {
                let Ok(task) = (unsafe { coll.get_Item(&Var::i4(i).0) }) else {
                    inv.unreadable_tasks += 1;
                    continue;
                };
                let Ok(tpath) = (unsafe { task.Path() }) else {
                    inv.unreadable_tasks += 1;
                    continue;
                };
                let tpath = bstr(&tpath);
                let enabled = unsafe { task.Enabled() }.map(|b| b.0 != 0).unwrap_or(false);
                match unsafe { task.Xml() } {
                    Ok(xml) => {
                        inv.tasks.insert(tpath.to_ascii_lowercase(), parse_task_xml(&tpath, &bstr(&xml), enabled));
                    }
                    Err(_) => inv.unreadable_tasks += 1,
                }
            }
        }
        Err(_) => inv.unreadable_folders.push(path.clone()),
    }
    if depth > 16 {
        return;
    }
    if let Ok(subs) = unsafe { folder.GetFolders(0) } {
        let n = unsafe { subs.Count() }.unwrap_or(0);
        for i in 1..=n {
            if let Ok(f) = unsafe { subs.get_Item(&Var::i4(i).0) } {
                walk(&f, inv, depth + 1);
            }
        }
    }
}

/// Enumerate all tasks (call from a blocking context).
pub(crate) fn enumerate() -> Result<Inventory, String> {
    with_com(|| {
        // SAFETY: standard in-proc COM activation on a COM-initialised thread.
        let svc: ITaskService = unsafe { CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER) }
            .map_err(|e| format!("Task Scheduler COM: {}", util::hresult_text(&e)))?;
        let e = Var::empty();
        // SAFETY: empty VARIANTs = local machine, current user.
        unsafe { svc.Connect(&e.0, &e.0, &e.0, &e.0) }.map_err(|e| format!("ITaskService::Connect: {}", util::hresult_text(&e)))?;
        // SAFETY: valid service.
        let root = unsafe { svc.GetFolder(&BSTR::from("\\")) }.map_err(|e| format!("GetFolder(\\): {}", util::hresult_text(&e)))?;
        let mut inv = Inventory::default();
        walk(&root, &mut inv, 0);
        Ok(inv)
    })
}

fn task_event(t: &Task, action: &str, sev: Severity) -> Event {
    let mut ev = util::event(ID, EventCategory::ScheduledTask, action, "polling", "taskscheduler")
        .severity(sev)
        .field("task_name", t.path.clone())
        .field("enabled", t.enabled)
        .field("actions", t.actions.clone())
        .field("triggers", t.triggers.clone())
        .field("run_as", t.run_as.clone())
        .field("run_level", t.run_level.clone())
        .field("author", t.author.clone())
        .field("hidden", t.hidden);
    if t.actions.iter().any(|a| suspicious_command(a)) {
        ev = ev.tag("suspicious_command");
    }
    if t.hidden {
        ev = ev.tag("hidden_task");
    }
    ev
}

fn suspicious(t: &Task) -> bool {
    t.actions.iter().any(|a| suspicious_command(a))
}

/// Diff two inventories into events.
pub(crate) fn diff_events(old: &BTreeMap<String, Task>, new: &BTreeMap<String, Task>, live: bool) -> Vec<Event> {
    let mut out = Vec::new();
    for (_, c) in util::diff_maps(old, new) {
        match c {
            Change::Added(t) => {
                if !live {
                    continue;
                }
                let sev = if suspicious(t)
                    || t.run_level.as_deref() == Some("HighestAvailable") && t.run_as.as_deref().is_some_and(|r| r.contains("S-1-5-18"))
                {
                    Severity::High
                } else {
                    Severity::Medium
                };
                out.push(
                    task_event(t, "task_create", sev)
                        .message(format!("Scheduled task created: {} → {}", t.path, t.actions.join("; ")))
                        .tag("persistence"),
                );
            }
            Change::Removed(t) => {
                if live {
                    out.push(task_event(t, "task_delete", Severity::Low).message(format!("Scheduled task deleted: {}", t.path)));
                }
            }
            Change::Changed { old: o, new: n } => {
                let mut changed = Vec::new();
                if o.actions != n.actions {
                    changed.push("actions");
                }
                if o.triggers != n.triggers {
                    changed.push("triggers");
                }
                if o.run_as != n.run_as || o.run_level != n.run_level {
                    changed.push("principal");
                }
                if o.enabled != n.enabled {
                    changed.push("enabled");
                }
                if o.hidden != n.hidden {
                    changed.push("hidden");
                }
                if changed.is_empty() && o.xml_hash != n.xml_hash {
                    changed.push("definition");
                }
                if changed.is_empty() {
                    continue;
                }
                // Enable/disable is not logged by TaskScheduler/Operational 140;
                // other changes are left to the event log when it is authoritative.
                if !live && !changed.contains(&"enabled") {
                    continue;
                }
                let sev = if changed.contains(&"actions") && suspicious(n) {
                    Severity::High
                } else if changed.contains(&"actions") || changed.contains(&"principal") {
                    Severity::Medium
                } else {
                    Severity::Low
                };
                let mut ev = task_event(n, "task_modify", sev)
                    .message(format!("Scheduled task modified: {} ({})", n.path, changed.join(", ")))
                    .field("changed", changed.clone());
                if changed.contains(&"actions") {
                    ev = ev.field("old_actions", o.actions.clone()).tag("persistence");
                }
                out.push(ev);
            }
        }
    }
    out
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    interval_secs: u64,
    /// Leave create/modify/delete to TaskScheduler/Operational (106/140/141)
    /// when that channel is enabled and readable.
    defer_to_eventlog: bool,
}

fn default_settings() -> serde_json::Value {
    json!({ "interval_secs": 60, "defer_to_eventlog": true })
}

const DOCS: &str = r#"# windows.scheduled_tasks

Enumerates every registered task (including hidden ones) through the Task
Scheduler COM API every `interval_secs` and emits `task_create`,
`task_modify` (`fields.changed`: actions, triggers, principal, enabled,
hidden, definition) and `task_delete`. Each event carries the task path,
actions (command + arguments, COM handlers), triggers, principal and run
level. The baseline is persisted: changes made while the agent was down are
reported at the next start.

* Unelevated, tasks of other users and some system folders cannot be read;
  the counts are reported by `probe()` as a limitation.
* **Duplicates:** with `defer_to_eventlog = true` (default) create / modify /
  delete are left to `Microsoft-Windows-TaskScheduler/Operational`
  (106 / 140 / 141 via `windows.eventlog`) whenever that channel is enabled
  and readable; this module then only reports enable/disable changes and
  changes found at start-up. The channel is disabled by default on Windows;
  enable with `wevtutil sl Microsoft-Windows-TaskScheduler/Operational /e:true`
  (Administrator). If you disable `windows.eventlog`, set
  `defer_to_eventlog = false`.
"#;

/// Task Scheduler polling monitor.
#[derive(Debug, Default)]
pub struct TasksCollector;

#[async_trait]
impl Collector for TasksCollector {
    fn manifest(&self) -> ModuleManifest {
        util::manifest(util::ManifestSpec {
            id: ID,
            name: "Windows scheduled tasks",
            description: "Task Scheduler inventory with create/modify/delete detection (actions, triggers, principal).",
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
            capabilities: &["scheduled_task.inventory", "scheduled_task.changes"],
            permissions: &["taskscheduler:read (all folders need Administrator)"],
            docs: DOCS,
        })
    }

    async fn probe(&self, env: &ProbeEnv) -> Vec<Capability> {
        let s: Settings = match util::parse_settings(&default_settings(), &env.settings) {
            Ok(s) => s,
            Err(e) => return vec![Capability::unavailable("scheduled_task.inventory", e.to_string())],
        };
        match tokio::task::spawn_blocking(enumerate).await {
            Ok(Ok(inv)) => {
                let poll = format!("polling every {} s", s.interval_secs);
                let gaps = if inv.unreadable_folders.is_empty() && inv.unreadable_tasks == 0 {
                    None
                } else {
                    Some(format!(
                        "{} tasks readable; {} folders and {} tasks not readable by this account (needs elevation)",
                        inv.tasks.len(),
                        inv.unreadable_folders.len(),
                        inv.unreadable_tasks
                    ))
                };
                vec![
                    match &gaps {
                        None => Capability::supported("scheduled_task.inventory", "taskscheduler-com"),
                        Some(g) => Capability::limited("scheduled_task.inventory", "taskscheduler-com", g.clone()).privileged(),
                    },
                    Capability::limited(
                        "scheduled_task.changes",
                        "polling",
                        format!(
                            "{poll}; tasks created and deleted between polls are missed (TaskScheduler/Operational 106/141 records them){}",
                            gaps.map(|g| format!("; {g}")).unwrap_or_default()
                        ),
                    ),
                ]
            }
            Ok(Err(e)) => vec![Capability::unavailable("scheduled_task.inventory", e)],
            Err(e) => vec![Capability::unavailable("scheduled_task.inventory", e.to_string())],
        }
    }

    async fn run(&self, ctx: CollectorContext) -> Result<(), CollectorError> {
        let s: Settings = util::parse_settings(&default_settings(), &ctx.settings)?;
        let interval = Duration::from_secs(s.interval_secs.max(5));
        let mut prev: Option<BTreeMap<String, Task>> = util::load_state(&ctx.state_dir, STATE_FILE);
        let mut startup = true;
        loop {
            let defer = s.defer_to_eventlog
                && tokio::task::spawn_blocking(|| crate::eventlog::channel_readable(crate::eventlog::normalize::TASK))
                    .await
                    .unwrap_or(false);
            match tokio::task::spawn_blocking(enumerate).await.map_err(CollectorError::other)? {
                Ok(inv) => {
                    if let Some(old) = &prev {
                        // Keep tasks that became unreadable (no false delete).
                        for ev in diff_events(old, &inv.tasks, startup || !defer) {
                            let ev = if startup { ev.field("detected_at_startup", true) } else { ev };
                            ctx.sink.emit(ev).await?;
                        }
                    }
                    if prev.as_ref() != Some(&inv.tasks)
                        && let Err(e) = util::save_state(&ctx.state_dir, STATE_FILE, &inv.tasks)
                    {
                        ctx.health.error(format!("cannot persist baseline: {e}"));
                    }
                    if inv.unreadable_folders.is_empty() && inv.unreadable_tasks == 0 {
                        ctx.health.healthy();
                    } else {
                        ctx.health.degraded(format!(
                            "{} task folders and {} tasks unreadable without elevation",
                            inv.unreadable_folders.len(),
                            inv.unreadable_tasks
                        ));
                    }
                    prev = Some(inv.tasks);
                    startup = false;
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

    const XML: &str = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Author>WIN-TEST01\alice</Author><URI>\Updater</URI></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger><TimeTrigger><StartBoundary>2026-01-01T00:00:00</StartBoundary></TimeTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings><Hidden>true</Hidden></Settings>
  <Actions Context="Author"><Exec><Command>powershell.exe</Command><Arguments>-nop -w hidden -enc SQBFAFgA</Arguments></Exec></Actions>
</Task>"#;

    #[test]
    fn parses_definition() {
        let t = parse_task_xml(r"\Updater", XML, true);
        assert_eq!(t.author.as_deref(), Some(r"WIN-TEST01\alice"));
        assert_eq!(t.run_as.as_deref(), Some("S-1-5-18"));
        assert_eq!(t.run_level.as_deref(), Some("HighestAvailable"));
        assert!(t.hidden);
        assert_eq!(t.actions, vec!["powershell.exe -nop -w hidden -enc SQBFAFgA".to_string()]);
        assert_eq!(t.triggers, vec!["LogonTrigger".to_string(), "TimeTrigger".to_string()]);
    }

    #[test]
    fn diff_and_deferral() {
        let t = parse_task_xml(r"\Updater", XML, true);
        let old = BTreeMap::new();
        let mut new = BTreeMap::new();
        new.insert("\\updater".to_string(), t.clone());
        let evs = diff_events(&old, &new, true);
        assert_eq!(evs[0].action, "task_create");
        assert_eq!(evs[0].severity, Severity::High);
        assert!(diff_events(&old, &new, false).is_empty(), "deferred to event log");
        let mut disabled = new.clone();
        disabled.get_mut("\\updater").unwrap().enabled = false;
        let evs = diff_events(&new, &disabled, false);
        assert_eq!(evs.len(), 1, "enable/disable is always reported");
        assert_eq!(evs[0].fields["changed"], json!(["enabled"]));
        let mut changed = new.clone();
        changed.get_mut("\\updater").unwrap().actions = vec!["C:\\x.exe".into()];
        assert!(diff_events(&new, &changed, false).is_empty());
        let evs = diff_events(&new, &changed, true);
        assert_eq!(evs[0].fields["old_actions"][0], "powershell.exe -nop -w hidden -enc SQBFAFgA");
    }

    #[test]
    fn live_enumeration() {
        let inv = enumerate().unwrap();
        assert!(!inv.tasks.is_empty(), "some tasks readable even unelevated");
    }
}
