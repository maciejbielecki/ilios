//! `linux.packages` — installed package inventory (dpkg / rpm) and package
//! install / upgrade / remove events from inventory diffs.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime};

use async_trait::async_trait;
use ilios_core::{
    Capability, Collector, CollectorContext, CollectorError, Event, EventCategory, EventSource, ModuleManifest, Outcome, ProbeEnv, Severity,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::util::{StateFile, manifest, parse_settings, sleep_or_cancel, which};

pub const ID: &str = "linux.packages";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Package {
    pub name: String,
    pub version: String,
    pub arch: String,
    pub vendor: Option<String>,
    /// `dpkg` or `rpm`.
    pub source: String,
}

impl Package {
    fn key(&self) -> String {
        format!("{}:{}:{}", self.source, self.name, self.arch)
    }
}

/// Parse `dpkg-query -W -f='${Package}\t${Version}\t${Architecture}\t${db:Status-Status}\t${Origin}\n'`.
pub fn parse_dpkg(text: &str, default_vendor: Option<&str>) -> Vec<Package> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            if f.len() < 4 || f[0].is_empty() || f[1].is_empty() {
                return None;
            }
            // Only installed packages (not config-files / half-installed).
            if f[3] != "installed" {
                return None;
            }
            let vendor = f.get(4).filter(|v| !v.is_empty()).map(|v| v.to_string()).or_else(|| default_vendor.map(str::to_string));
            Some(Package { name: f[0].into(), version: f[1].into(), arch: f[2].into(), vendor, source: "dpkg".into() })
        })
        .collect()
}

/// Parse `rpm -qa --qf '%{NAME}\t%{EPOCH}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{VENDOR}\n'`.
pub fn parse_rpm(text: &str) -> Vec<Package> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            if f.len() < 4 || f[0].is_empty() || f[0] == "gpg-pubkey" {
                return None;
            }
            let version = if f[1] == "(none)" || f[1].is_empty() { f[2].to_string() } else { format!("{}:{}", f[1], f[2]) };
            let vendor = f.get(4).filter(|v| !v.is_empty() && **v != "(none)").map(|v| v.to_string());
            Some(Package {
                name: f[0].into(),
                version,
                arch: if f[3] == "(none)" { String::new() } else { f[3].into() },
                vendor,
                source: "rpm".into(),
            })
        })
        .collect()
}

// --- Version comparison (dpkg algorithm; adequate for rpm EVR as well) -------

fn order(c: Option<char>) -> i32 {
    match c {
        None => 0,
        Some('~') => -1,
        Some(c) if c.is_ascii_digit() => 0,
        Some(c) if c.is_ascii_alphabetic() => c as i32,
        Some(c) => c as i32 + 256,
    }
}

fn verrevcmp(a: &str, b: &str) -> Ordering {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let (mut i, mut j) = (0, 0);
    while i < a.len() || j < b.len() {
        let mut first_diff = 0;
        while (i < a.len() && !a[i].is_ascii_digit()) || (j < b.len() && !b[j].is_ascii_digit()) {
            let ac = order(a.get(i).copied().filter(|c| !c.is_ascii_digit()));
            let bc = order(b.get(j).copied().filter(|c| !c.is_ascii_digit()));
            if ac != bc {
                return ac.cmp(&bc);
            }
            if i < a.len() && !a[i].is_ascii_digit() {
                i += 1;
            }
            if j < b.len() && !b[j].is_ascii_digit() {
                j += 1;
            }
        }
        while i < a.len() && a[i] == '0' {
            i += 1;
        }
        while j < b.len() && b[j] == '0' {
            j += 1;
        }
        while i < a.len() && a[i].is_ascii_digit() && j < b.len() && b[j].is_ascii_digit() {
            if first_diff == 0 {
                first_diff = a[i] as i32 - b[j] as i32;
            }
            i += 1;
            j += 1;
        }
        if i < a.len() && a[i].is_ascii_digit() {
            return Ordering::Greater;
        }
        if j < b.len() && b[j].is_ascii_digit() {
            return Ordering::Less;
        }
        if first_diff != 0 {
            return first_diff.cmp(&0);
        }
    }
    Ordering::Equal
}

/// Compare `[epoch:]upstream[-revision]` versions.
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let split = |v: &str| -> (u64, String, String) {
        let (epoch, rest) = match v.split_once(':') {
            Some((e, r)) if e.chars().all(|c| c.is_ascii_digit()) => (e.parse().unwrap_or(0), r),
            _ => (0, v),
        };
        let (up, rev) = match rest.rsplit_once('-') {
            Some((u, r)) => (u.to_string(), r.to_string()),
            None => (rest.to_string(), String::new()),
        };
        (epoch, up, rev)
    };
    let (ea, ua, ra) = split(a);
    let (eb, ub, rb) = split(b);
    ea.cmp(&eb).then_with(|| verrevcmp(&ua, &ub)).then_with(|| verrevcmp(&ra, &rb))
}

// --- Collection ---------------------------------------------------------------

const DPKG_STATUS: &str = "/var/lib/dpkg/status";
const RPM_DBS: &[&str] = &["/var/lib/rpm", "/usr/lib/sysimage/rpm"];

fn os_vendor() -> Option<String> {
    let t = std::fs::read_to_string("/etc/os-release").ok()?;
    t.lines().find_map(|l| l.strip_prefix("NAME=")).map(|v| v.trim_matches('"').to_string())
}

async fn run_cmd(bin: &Path, args: &[&str]) -> Result<String, String> {
    let out = tokio::time::timeout(Duration::from_secs(120), tokio::process::Command::new(bin).args(args).kill_on_drop(true).output())
        .await
        .map_err(|_| format!("{} timed out", bin.display()))?
        .map_err(|e| format!("{}: {e}", bin.display()))?;
    if !out.status.success() {
        return Err(format!("{} failed: {}", bin.display(), String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

/// Which package managers are present and usable.
pub fn managers() -> Vec<&'static str> {
    let mut v = Vec::new();
    if Path::new(DPKG_STATUS).exists() && which("dpkg-query").is_some() {
        v.push("dpkg");
    }
    if RPM_DBS.iter().any(|d| Path::new(d).is_dir() && std::fs::read_dir(d).is_ok_and(|mut r| r.next().is_some())) && which("rpm").is_some()
    {
        v.push("rpm");
    }
    v
}

pub async fn inventory(mgrs: &[&str]) -> Result<Vec<Package>, String> {
    let mut all = Vec::new();
    let vendor = os_vendor();
    for m in mgrs {
        match *m {
            "dpkg" => {
                let bin = which("dpkg-query").ok_or("dpkg-query not found")?;
                let t = run_cmd(&bin, &["-W", "-f=${Package}\\t${Version}\\t${Architecture}\\t${db:Status-Status}\\t${Origin}\\n"]).await?;
                all.extend(parse_dpkg(&t, vendor.as_deref()));
            }
            "rpm" => {
                let bin = which("rpm").ok_or("rpm not found")?;
                let t = run_cmd(&bin, &["-qa", "--qf", "%{NAME}\\t%{EPOCH}\\t%{VERSION}-%{RELEASE}\\t%{ARCH}\\t%{VENDOR}\\n"]).await?;
                all.extend(parse_rpm(&t));
            }
            _ => {}
        }
    }
    all.sort_by_key(|a| a.key());
    Ok(all)
}

fn db_mtime(mgrs: &[&str]) -> Option<SystemTime> {
    let mut paths: Vec<&str> = Vec::new();
    if mgrs.contains(&"dpkg") {
        paths.push(DPKG_STATUS);
    }
    if mgrs.contains(&"rpm") {
        paths.extend(RPM_DBS);
    }
    paths.iter().filter_map(|p| std::fs::metadata(p).ok()?.modified().ok()).max()
}

/// Inventory events, `chunk` packages each.
pub fn inventory_events(pkgs: &[Package], chunk: usize) -> Vec<Event> {
    let chunk = chunk.clamp(1, 50_000);
    let total = pkgs.len().div_ceil(chunk).max(1);
    let inventory_id = uuid_like();
    let sources: Vec<String> = {
        let mut s: Vec<String> = pkgs.iter().map(|p| p.source.clone()).collect();
        s.sort();
        s.dedup();
        s
    };
    let chunks: Vec<&[Package]> = if pkgs.is_empty() { vec![&[]] } else { pkgs.chunks(chunk).collect() };
    chunks
        .into_iter()
        .enumerate()
        .map(|(i, c)| {
            let list: Vec<serde_json::Value> = c
                .iter()
                .map(|p| json!({"name": p.name, "version": p.version, "vendor": p.vendor, "source": p.source, "arch": p.arch}))
                .collect();
            Event::new(ID, EventCategory::Inventory, "software_inventory")
                .severity(Severity::Info)
                .outcome(Outcome::Success)
                .message(format!("software inventory: {} packages ({}), part {}/{}", pkgs.len(), sources.join(", "), i + 1, total))
                .source(EventSource { kind: sources.join(",").to_string(), name: Some("package database".into()), ..Default::default() })
                .field("packages", serde_json::Value::Array(list))
                .field("inventory_id", inventory_id.clone())
                .field("chunk", i + 1)
                .field("chunks", total)
                .field("total_packages", pkgs.len())
        })
        .collect()
}

fn uuid_like() -> String {
    let n = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    format!("{:x}-{:x}", n, std::process::id())
}

fn change_event(action: &str, p: &Package, old: Option<&Package>) -> Event {
    let sev = match action {
        "package_remove" => Severity::Low,
        _ => Severity::Info,
    };
    let msg = match old {
        Some(o) => format!("{action} {} {} → {} ({})", p.name, o.version, p.version, p.source),
        None => format!("{action} {} {} ({})", p.name, p.version, p.source),
    };
    let mut ev = Event::new(ID, EventCategory::Inventory, action)
        .severity(sev)
        .outcome(Outcome::Success)
        .message(msg)
        .source(EventSource { kind: p.source.clone(), name: Some("package database".into()), ..Default::default() })
        .field("package", p.name.clone())
        .field("version", p.version.clone())
        .field("arch", p.arch.clone())
        .field("package_source", p.source.clone());
    if let Some(o) = old {
        ev.fields.insert("old_version".into(), o.version.clone().into());
    }
    ev
}

/// Diff two inventories into install/upgrade/downgrade/remove events.
pub fn diff_inventory(old: &[Package], new: &[Package]) -> Vec<Event> {
    let om: BTreeMap<String, &Package> = old.iter().map(|p| (p.key(), p)).collect();
    let nm: BTreeMap<String, &Package> = new.iter().map(|p| (p.key(), p)).collect();
    let mut out = Vec::new();
    for (k, p) in &nm {
        match om.get(k) {
            None => out.push(change_event("package_install", p, None)),
            Some(o) if o.version != p.version => {
                // Downgrades use the shared `package_upgrade` action (version
                // change) and are flagged with `fields.downgrade = true`.
                let mut ev = change_event("package_upgrade", p, Some(o));
                if compare_versions(&p.version, &o.version) == Ordering::Less {
                    ev.severity = Severity::Medium;
                    ev.fields.insert("downgrade".into(), true.into());
                    ev.message = ev.message.replacen("package_upgrade", "package_upgrade (downgrade)", 1);
                }
                out.push(ev);
            }
            _ => {}
        }
    }
    for (k, o) in &om {
        if !nm.contains_key(k) {
            out.push(change_event("package_remove", o, None));
        }
    }
    out
}

// --- Collector -----------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Config {
    pub inventory_interval_hours: u64,
    /// How often the package database modification time is checked.
    pub check_interval_secs: u64,
    pub chunk_size: usize,
    pub change_events: bool,
    /// Above this number of changes in one diff, a single summary event is emitted.
    pub max_change_events: usize,
}

impl Default for Config {
    fn default() -> Self {
        Config { inventory_interval_hours: 24, check_interval_secs: 60, chunk_size: 5000, change_events: true, max_change_events: 500 }
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct State {
    packages: Vec<Package>,
    last_inventory_unix: i64,
}

pub struct Packages;

#[async_trait]
impl Collector for Packages {
    fn manifest(&self) -> ModuleManifest {
        let mut m = manifest(
            ID,
            "Installed packages",
            "Periodic software inventory from dpkg / rpm (for vulnerability matching) and package install, upgrade, \
             downgrade and removal events.",
        );
        m.config_schema = json!({
            "type": "object",
            "properties": {
                "inventory_interval_hours": {"type": "integer", "minimum": 1, "maximum": 720, "default": 24},
                "check_interval_secs": {"type": "integer", "minimum": 10, "maximum": 3600, "default": 60},
                "chunk_size": {"type": "integer", "minimum": 100, "maximum": 50000, "default": 5000},
                "change_events": {"type": "boolean", "default": true},
                "max_change_events": {"type": "integer", "minimum": 1, "default": 500}
            },
            "additionalProperties": false
        });
        m.default_settings = json!({"inventory_interval_hours": 24, "check_interval_secs": 60, "chunk_size": 5000, "change_events": true, "max_change_events": 500});
        m.enabled_by_default = true;
        m.capabilities = vec!["inventory.packages".into(), "inventory.changes".into()];
        m.permissions = vec!["exec:dpkg-query / rpm (no root needed)".into()];
        m.docs = DOCS.into();
        m
    }

    async fn probe(&self, env: &ProbeEnv) -> Vec<Capability> {
        let cfg: Config = parse_settings(&env.settings).unwrap_or_default();
        let mgrs = managers();
        if mgrs.is_empty() {
            let d = "no dpkg or rpm package database found";
            return vec![Capability::unavailable("inventory.packages", d), Capability::unavailable("inventory.changes", d)];
        }
        let mech = mgrs.join("+");
        let inv = match inventory(&mgrs).await {
            Ok(p) if !p.is_empty() => Capability::supported("inventory.packages", mech.clone()),
            Ok(_) => Capability::limited("inventory.packages", mech.clone(), "package database is empty"),
            Err(e) => Capability::unavailable("inventory.packages", e),
        };
        let changes = if !cfg.change_events {
            Capability::unavailable("inventory.changes", "disabled by configuration")
        } else if inv.status == ilios_core::CapabilityStatus::Unavailable {
            Capability::unavailable("inventory.changes", inv.detail.clone())
        } else {
            Capability::limited(
                "inventory.changes",
                mech,
                format!(
                    "inventory diff when the package database changes (checked every {}s); the user/process that ran the package manager is not attributed",
                    cfg.check_interval_secs
                ),
            )
        };
        vec![inv, changes]
    }

    async fn run(&self, ctx: CollectorContext) -> Result<(), CollectorError> {
        let cfg: Config = parse_settings(&ctx.settings)?;
        let mgrs = managers();
        if mgrs.is_empty() {
            return Err(CollectorError::Unavailable("no dpkg or rpm package database found".into()));
        }
        let sf = StateFile::new(&ctx.state_dir, "packages.json");
        let mut state: State = sf.load().unwrap_or_default();
        let had_state = !state.packages.is_empty();
        let inv_every = Duration::from_secs(cfg.inventory_interval_hours.clamp(1, 720) * 3600);
        let check = Duration::from_secs(cfg.check_interval_secs.clamp(10, 3600));
        let mut last_mtime: Option<SystemTime> = None;
        let mut first = true;
        let mut last_inv_at = Instant::now();
        let since_last = chrono::Utc::now().timestamp() - state.last_inventory_unix;
        let mut inventory_due = !had_state || since_last < 0 || since_last as u64 >= inv_every.as_secs();
        if !inventory_due {
            // Next inventory when the persisted interval elapses.
            last_inv_at = Instant::now().checked_sub(Duration::from_secs(since_last as u64)).unwrap_or_else(Instant::now);
        }
        ctx.health.healthy();
        loop {
            let mtime = db_mtime(&mgrs);
            let changed = first || mtime != last_mtime;
            if last_inv_at.elapsed() >= inv_every {
                inventory_due = true;
            }
            if changed || inventory_due {
                match inventory(&mgrs).await {
                    Ok(pkgs) => {
                        if cfg.change_events && (had_state || !first) {
                            let evs = diff_inventory(&state.packages, &pkgs);
                            if evs.len() > cfg.max_change_events.max(1) {
                                let ev = Event::new(ID, EventCategory::Inventory, "package_transaction")
                                    .severity(Severity::Low)
                                    .outcome(Outcome::Success)
                                    .message(format!("{} package changes (summarised)", evs.len()))
                                    .field("changes", evs.len())
                                    .field("installed", evs.iter().filter(|e| e.action == "package_install").count())
                                    .field("upgraded", evs.iter().filter(|e| e.action == "package_upgrade").count())
                                    .field("removed", evs.iter().filter(|e| e.action == "package_remove").count());
                                ctx.sink.emit(ev).await?;
                                inventory_due = true;
                            } else {
                                if !evs.is_empty() {
                                    inventory_due = true;
                                }
                                for ev in evs {
                                    ctx.sink.emit(ev).await?;
                                }
                            }
                        }
                        if inventory_due {
                            for ev in inventory_events(&pkgs, cfg.chunk_size) {
                                ctx.sink.emit(ev).await?;
                            }
                            state.last_inventory_unix = chrono::Utc::now().timestamp();
                            last_inv_at = Instant::now();
                            inventory_due = false;
                        }
                        if pkgs != state.packages || first {
                            state.packages = pkgs;
                            if let Err(e) = sf.save(&state) {
                                ctx.health.error(format!("cannot persist package state: {e}"));
                            }
                        }
                        last_mtime = mtime;
                        ctx.health.healthy();
                    }
                    Err(e) => ctx.health.error(e),
                }
            }
            first = false;
            if !sleep_or_cancel(&ctx.cancel, check).await {
                return Ok(());
            }
        }
    }
}

const DOCS: &str = r#"# linux.packages

**Inventory.** At start (unless an inventory was sent less than
`inventory_interval_hours` ago), every `inventory_interval_hours` (default 24)
and after every package change, the installed packages are listed with
`dpkg-query` (installed state only) and/or `rpm -qa` and sent as
`category=inventory, action=software_inventory` events in chunks of
`chunk_size` with `fields.packages = [{name, version, vendor, source:
"dpkg"|"rpm", arch}]` (`fields.inventory_id`, `chunk`, `chunks`,
`total_packages`). rpm versions include the epoch (`1:2.3-4.el9`); dpkg's
vendor is the package Origin, else the distribution name.

**Changes.** The package database modification time (`/var/lib/dpkg/status`,
`/var/lib/rpm`, `/usr/lib/sysimage/rpm`) is checked every
`check_interval_secs`; when it changed the inventory is re-read and diffed
against the persisted previous one: `package_install`, `package_upgrade`,
(a downgrade is a medium `package_upgrade` with `fields.downgrade=true`) and `package_remove` with `fields.package`,
`version`, `old_version`, `arch`, `package_source`. Large transactions
(> `max_change_events`) produce one `package_transaction` summary. Changes
made while the agent was stopped are reported at the next start. The
dnf/yum/zypper/PackageKit log lines are additionally reported by
`linux.journald`."#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_compare() {
        use Ordering::*;
        for (a, b, o) in [
            ("1.0", "1.0", Equal),
            ("1.0-1", "1.0-2", Less),
            ("1:0.9", "2.0", Greater),
            ("1.0~rc1", "1.0", Less),
            ("3.0.11-1~deb12u2", "3.0.11-1~deb12u1", Greater),
            ("2.39-0ubuntu8.3", "2.39-0ubuntu8", Greater),
            ("1.10", "1.9", Greater),
            ("1.0a", "1.0", Greater),
            ("5.14.0-362.8.1.el9_3", "5.14.0-284.30.1.el9_2", Greater),
        ] {
            assert_eq!(compare_versions(a, b), o, "{a} vs {b}");
        }
    }

    #[test]
    fn parse_and_diff() {
        let d = parse_dpkg(
            "bash\t5.2.21-2ubuntu4\tamd64\tinstalled\t\nold\t1.0\tamd64\tconfig-files\t\nlibc6\t2.39-0ubuntu8\tamd64\tinstalled\tUbuntu\n",
            Some("Ubuntu"),
        );
        assert_eq!(d.len(), 2);
        assert_eq!(d[0].vendor.as_deref(), Some("Ubuntu"));
        let r = parse_rpm(
            "bash\t(none)\t5.1.8-6.el9\tx86_64\tRocky Enterprise Software Foundation\nopenssl\t1\t3.0.7-24.el9\tx86_64\t(none)\ngpg-pubkey\t(none)\tabc-def\t(none)\t(none)\n",
        );
        assert_eq!(r.len(), 2);
        assert_eq!(r[1].version, "1:3.0.7-24.el9");
        assert_eq!(r[1].vendor, None);
        let mut n = d.clone();
        n[0].version = "5.2.21-2ubuntu5".into();
        n.remove(1);
        n.push(Package { name: "nmap".into(), version: "7.94".into(), arch: "amd64".into(), vendor: None, source: "dpkg".into() });
        let evs = diff_inventory(&d, &n);
        let acts: Vec<(&str, &str)> = evs.iter().map(|e| (e.action.as_str(), e.fields["package"].as_str().unwrap())).collect();
        assert_eq!(acts, vec![("package_upgrade", "bash"), ("package_install", "nmap"), ("package_remove", "libc6")]);
        assert_eq!(evs[0].fields["old_version"], "5.2.21-2ubuntu4");
    }

    #[test]
    fn inventory_chunks() {
        let pkgs: Vec<Package> = (0..12)
            .map(|i| Package { name: format!("p{i}"), version: "1".into(), arch: "amd64".into(), vendor: None, source: "dpkg".into() })
            .collect();
        let evs = inventory_events(&pkgs, 5);
        assert_eq!(evs.len(), 3);
        assert_eq!(evs[2].fields["packages"].as_array().unwrap().len(), 2);
        assert!(evs.iter().all(|e| e.category == EventCategory::Inventory && e.action == "software_inventory"));
        assert_eq!(evs[0].fields["packages"][0]["source"], "dpkg");
    }

    #[tokio::test]
    async fn live_inventory() {
        let m = managers();
        if m.is_empty() {
            return;
        }
        let p = inventory(&m).await.unwrap();
        assert!(p.iter().any(|p| p.name == "bash" || p.name == "coreutils"), "{} packages", p.len());
    }
}
