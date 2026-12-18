//! `windows.software` — installed software from the Uninstall registry keys
//! (64-bit, 32-bit and per-user) as periodic inventory plus
//! install / uninstall / update change events.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ilios_core::{Capability, Collector, CollectorContext, CollectorError, Event, EventCategory, ModuleManifest, ProbeEnv, Severity};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::reg::{RegKey, View};
use crate::util::{self, Change};

pub(crate) const ID: &str = "windows.software";
const STATE_FILE: &str = "software_baseline.json";
const UNINSTALL: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

/// One installed package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Package {
    pub name: String,
    pub version: Option<String>,
    pub vendor: Option<String>,
    /// `x64`, `x86` or `None` for per-user entries (unknown).
    pub arch: Option<String>,
    /// `machine` or `user:<SID>`.
    pub scope: String,
}

impl Package {
    fn json(&self) -> serde_json::Value {
        json!({ "name": self.name, "version": self.version, "vendor": self.vendor, "source": "registry", "arch": self.arch })
    }
}

/// Which Uninstall roots to read.
fn roots() -> Vec<(String, View, Option<&'static str>, String)> {
    let native = if cfg!(target_pointer_width = "64") || is_wow64() { "x64" } else { "x86" };
    let mut v = vec![(format!(r"HKLM\{UNINSTALL}"), View::Native64, Some(native), "machine".to_string())];
    if native == "x64" {
        v.push((format!(r"HKLM\{UNINSTALL}"), View::Wow32, Some("x86"), "machine".to_string()));
    }
    for sid in crate::registry::loaded_user_hives() {
        v.push((format!(r"HKU\{sid}\{UNINSTALL}"), View::Native64, None, format!("user:{sid}")));
    }
    v
}

fn is_wow64() -> bool {
    std::env::var_os("PROCESSOR_ARCHITEW6432").is_some()
}

/// Result of reading the inventory.
#[derive(Debug, Default)]
pub(crate) struct Inventory {
    pub packages: BTreeMap<String, Package>,
    pub unreadable: Vec<String>,
}

pub(crate) fn read_inventory() -> Inventory {
    let mut inv = Inventory::default();
    for (path, view, arch, scope) in roots() {
        let key = match RegKey::open(&path, view) {
            Ok(k) => k,
            Err(2) => continue,
            Err(c) => {
                inv.unreadable.push(format!("{path}: {}", util::win32_error_text(c)));
                continue;
            }
        };
        for sub in key.subkeys().unwrap_or_default() {
            let Ok(k) = key.open_sub(&sub, view) else { continue };
            if let Some(p) = package_from(&k, arch, &scope) {
                let id = format!("{scope}|{}|{sub}", arch.unwrap_or("-")).to_lowercase();
                inv.packages.insert(id, p);
            }
        }
    }
    inv
}

/// Filtering rules shared by the reader and tests.
pub(crate) fn include(name: Option<&str>, system_component: Option<u32>, parent: Option<&str>, release_type: Option<&str>) -> bool {
    let Some(n) = name.map(str::trim).filter(|n| !n.is_empty()) else { return false };
    if system_component == Some(1) || parent.is_some_and(|p| !p.is_empty()) {
        return false;
    }
    if release_type.is_some_and(|r| matches!(r, "Update" | "Hotfix" | "Security Update" | "Update Rollup")) {
        return false;
    }
    !n.starts_with("KB") || n.contains(' ')
}

fn package_from(k: &RegKey, arch: Option<&str>, scope: &str) -> Option<Package> {
    let name = k.string("DisplayName");
    if !include(name.as_deref(), k.dword("SystemComponent"), k.string("ParentKeyName").as_deref(), k.string("ReleaseType").as_deref()) {
        return None;
    }
    Some(Package {
        name: name?.trim().to_string(),
        version: k.string("DisplayVersion").map(|v| v.trim().to_string()).filter(|v| !v.is_empty()),
        vendor: k.string("Publisher").map(|v| v.trim().to_string()).filter(|v| !v.is_empty()),
        arch: arch.map(str::to_string),
        scope: scope.to_string(),
    })
}

fn pkg_event(action: &str, p: &Package, old_version: Option<&str>) -> Event {
    let msg = match action {
        "package_install" => format!("Software installed: {} {}", p.name, p.version.clone().unwrap_or_default()),
        "package_remove" => format!("Software removed: {} {}", p.name, p.version.clone().unwrap_or_default()),
        _ => format!("Software updated: {} {} -> {}", p.name, old_version.unwrap_or("?"), p.version.clone().unwrap_or_default()),
    };
    let mut ev = util::event(ID, EventCategory::Inventory, action, "polling", "uninstall-registry")
        .severity(if action == "package_install" { Severity::Low } else { Severity::Info })
        .field("packages", vec![p.json()])
        .field("scope", p.scope.clone())
        .message(msg);
    if let Some(o) = old_version {
        ev = ev.field("old_version", o);
    }
    ev
}

/// Diff two inventories.
pub(crate) fn diff_events(old: &BTreeMap<String, Package>, new: &BTreeMap<String, Package>) -> Vec<Event> {
    util::diff_maps(old, new)
        .into_iter()
        .filter_map(|(_, c)| match c {
            Change::Added(p) => Some(pkg_event("package_install", p, None)),
            Change::Removed(p) => Some(pkg_event("package_remove", p, None)),
            Change::Changed { old: o, new: n } if o.version != n.version => Some(pkg_event("package_upgrade", n, o.version.as_deref())),
            Change::Changed { .. } => None,
        })
        .collect()
}

/// Full inventory record.
pub(crate) fn inventory_event(inv: &BTreeMap<String, Package>) -> Event {
    let pkgs: Vec<serde_json::Value> = inv.values().map(Package::json).collect();
    util::event(ID, EventCategory::Inventory, "software_inventory", "polling", "uninstall-registry")
        .field("package_count", pkgs.len())
        .field("packages", pkgs)
        .message(format!("Software inventory: {} packages", inv.len()))
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    interval_secs: u64,
    inventory_interval_secs: u64,
}

fn default_settings() -> serde_json::Value {
    json!({ "interval_secs": 300, "inventory_interval_secs": 86400 })
}

const DOCS: &str = r#"# windows.software

Reads installed programs from the Uninstall registry keys — 64-bit
(`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`), 32-bit
(`WOW6432Node`) and per-user (every loaded `HKU\<SID>` hive) — skipping
system components and updates.

* every `inventory_interval_secs` (and at start) an `inventory` /
  `software_inventory` event with `fields.packages` =
  `[{name, version, vendor, source: "registry", arch}]` (`arch` is null for
  per-user entries, whose bitness is not recorded);
* every `interval_secs` the list is diffed: `package_install`,
  `package_remove`, `package_upgrade` (`fields.old_version`), each with a
  one-element `fields.packages`. The baseline is persisted, so changes while
  the agent was down are reported at start.

Not covered: Store/MSIX apps, portable programs, software of users whose
hive is not loaded (other users need elevation and must be logged on).
"#;

/// Installed software monitor.
#[derive(Debug, Default)]
pub struct SoftwareCollector;

#[async_trait]
impl Collector for SoftwareCollector {
    fn manifest(&self) -> ModuleManifest {
        util::manifest(util::ManifestSpec {
            id: ID,
            name: "Windows installed software",
            description: "Installed software inventory from the Uninstall registry keys with install/uninstall/update detection.",
            schema: json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "interval_secs": { "type": "integer", "minimum": 10, "maximum": 86400 },
                    "inventory_interval_secs": { "type": "integer", "minimum": 0, "maximum": 2592000, "description": "0 = inventory only at start." }
                }
            }),
            defaults: default_settings(),
            enabled_by_default: true,
            capabilities: &["inventory.software", "inventory.software_changes"],
            permissions: &["registry:read"],
            docs: DOCS,
        })
    }

    async fn probe(&self, env: &ProbeEnv) -> Vec<Capability> {
        let s: Settings = match util::parse_settings(&default_settings(), &env.settings) {
            Ok(s) => s,
            Err(e) => return vec![Capability::unavailable("inventory.software", e.to_string())],
        };
        let inv = tokio::task::spawn_blocking(read_inventory).await.unwrap_or_default();
        let detail = format!(
            "{} packages from Uninstall keys; Store/MSIX and portable apps are not covered; other users' hives only when loaded{}",
            inv.packages.len(),
            if inv.unreadable.is_empty() { String::new() } else { format!("; unreadable: {}", inv.unreadable.join("; ")) }
        );
        vec![
            Capability::limited("inventory.software", "registry", detail),
            Capability::limited("inventory.software_changes", "polling", format!("polling every {} s", s.interval_secs)),
        ]
    }

    async fn run(&self, ctx: CollectorContext) -> Result<(), CollectorError> {
        let s: Settings = util::parse_settings(&default_settings(), &ctx.settings)?;
        let interval = Duration::from_secs(s.interval_secs.max(10));
        let mut prev: Option<BTreeMap<String, Package>> = util::load_state(&ctx.state_dir, STATE_FILE);
        let mut last_inv: Option<Instant> = None;
        loop {
            let inv = tokio::task::spawn_blocking(read_inventory).await.map_err(CollectorError::other)?;
            if let Some(old) = &prev {
                for ev in diff_events(old, &inv.packages) {
                    ctx.sink.emit(ev).await?;
                }
            }
            let due = match last_inv {
                None => true,
                Some(t) => s.inventory_interval_secs > 0 && t.elapsed() >= Duration::from_secs(s.inventory_interval_secs),
            };
            if due {
                ctx.sink.emit(inventory_event(&inv.packages)).await?;
                last_inv = Some(Instant::now());
            }
            if prev.as_ref() != Some(&inv.packages)
                && let Err(e) = util::save_state(&ctx.state_dir, STATE_FILE, &inv.packages)
            {
                ctx.health.error(format!("cannot persist baseline: {e}"));
            }
            if inv.unreadable.is_empty() {
                ctx.health.healthy()
            } else {
                ctx.health.degraded(inv.unreadable.join("; "))
            }
            prev = Some(inv.packages);
            if util::sleep_or_cancel(&ctx.cancel, interval).await {
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(name: &str, v: &str) -> Package {
        Package {
            name: name.into(),
            version: Some(v.into()),
            vendor: Some("ACME".into()),
            arch: Some("x64".into()),
            scope: "machine".into(),
        }
    }

    #[test]
    fn filtering() {
        assert!(include(Some("7-Zip 23.01 (x64)"), None, None, None));
        assert!(!include(None, None, None, None));
        assert!(!include(Some("Component"), Some(1), None, None));
        assert!(!include(Some("Security Update for X"), None, Some("X"), None));
        assert!(!include(Some("KB5005565"), None, None, None));
        assert!(!include(Some("Hotfix"), None, None, Some("Hotfix")));
    }

    #[test]
    fn diff_and_inventory_shape() {
        let mut old = BTreeMap::new();
        old.insert("a".into(), p("App", "1.0"));
        old.insert("b".into(), p("Gone", "2.0"));
        let mut new = BTreeMap::new();
        new.insert("a".into(), p("App", "1.1"));
        new.insert("c".into(), p("New", "3.0"));
        let evs = diff_events(&old, &new);
        let acts: Vec<_> = evs.iter().map(|e| e.action.as_str()).collect();
        assert!(acts.contains(&"package_install") && acts.contains(&"package_remove") && acts.contains(&"package_upgrade"));
        let up = evs.iter().find(|e| e.action == "package_upgrade").unwrap();
        assert_eq!(up.fields["old_version"], "1.0");
        let inv = inventory_event(&new);
        assert_eq!(inv.category, EventCategory::Inventory);
        assert_eq!(inv.fields["packages"][0], json!({"name":"App","version":"1.1","vendor":"ACME","source":"registry","arch":"x64"}));
    }

    #[test]
    fn live_inventory() {
        let inv = read_inventory();
        assert!(!inv.packages.is_empty());
        assert!(inv.packages.values().any(|p| p.arch.as_deref() == Some("x64")));
    }
}
