//! `linux.systemd` — unit state changes and unit-file persistence changes.

use std::collections::{BTreeMap, HashMap};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use ilios_core::{
    Capability, Collector, CollectorContext, CollectorError, Event, EventCategory, EventSource, ModuleManifest, Outcome, PrivacyPolicy,
    ProbeEnv, ServiceInfo, ServiceMonitor, Severity,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::util::{StateFile, fnv1a64, list_dir, manifest, parse_settings, read_user_text, sleep_or_cancel, user_homes, which};

pub const ID: &str = "linux.systemd";

pub const SYSTEM_UNIT_DIRS: &[&str] =
    &["/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"];
pub const USER_UNIT_DIRS: &[&str] = &["/etc/systemd/user", "/usr/lib/systemd/user"];

// ---------------------------------------------------------------------------
// Unit files
// ---------------------------------------------------------------------------

/// Parsed security-relevant settings of a unit file (or drop-in).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitSettings {
    pub exec_start: Vec<String>,
    pub user: Option<String>,
    /// Timer settings (`OnCalendar=`, `OnBootSec=` …) as `key=value`.
    pub timer: Vec<String>,
    /// `Unit=` of a timer.
    pub unit: Option<String>,
}

/// Parse a unit file: `[Service] ExecStart=`/`User=` and `[Timer]` keys,
/// with line continuations and ExecStart resets (`ExecStart=` empty).
pub fn parse_unit(text: &str) -> UnitSettings {
    let mut s = UnitSettings::default();
    let mut section = String::new();
    let mut logical = Vec::new();
    let mut cur = String::new();
    for line in text.lines() {
        let l = line.trim_end();
        let piece = if cur.is_empty() { l } else { l.trim_start() };
        if let Some(stripped) = piece.strip_suffix('\\') {
            cur.push_str(stripped.trim_end());
            cur.push(' ');
            continue;
        }
        cur.push_str(piece);
        logical.push(std::mem::take(&mut cur));
    }
    if !cur.is_empty() {
        logical.push(cur);
    }
    for l in logical {
        let l = l.trim();
        if l.is_empty() || l.starts_with('#') || l.starts_with(';') {
            continue;
        }
        if l.starts_with('[') {
            section = l.trim_matches(['[', ']']).to_string();
            continue;
        }
        let Some((k, v)) = l.split_once('=') else { continue };
        let (k, v) = (k.trim(), v.trim());
        match (section.as_str(), k) {
            ("Service", "ExecStart") => {
                if v.is_empty() {
                    s.exec_start.clear();
                } else {
                    s.exec_start.push(v.trim_start_matches(['-', '@', '+', '!', ':']).to_string());
                }
            }
            ("Service", "User") => s.user = Some(v.to_string()),
            ("Timer", "Unit") => s.unit = Some(v.to_string()),
            ("Timer", k) if k.starts_with("On") => s.timer.push(format!("{k}={v}")),
            _ => {}
        }
    }
    s
}

/// Fingerprint of one entry in a unit directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fp {
    /// `unit`, `dropin` or `link` (enablement symlink in *.wants / *.requires).
    pub kind: String,
    pub hash: u64,
    pub link: Option<String>,
    pub mtime: i64,
    pub size: u64,
    pub ino: u64,
    pub settings: UnitSettings,
}

fn unit_type(name: &str) -> Option<&str> {
    name.rsplit_once('.').map(|(_, t)| t)
}

/// Scan unit directories; `types` filters unit types (`service`, `timer` …).
pub fn scan_units(dirs: &[PathBuf], types: &[String], prev: &BTreeMap<String, Fp>) -> BTreeMap<String, Fp> {
    let mut out = BTreeMap::new();
    let mut seen_dirs = Vec::new();
    for d in dirs {
        let Ok(canon) = std::fs::canonicalize(d) else { continue };
        if seen_dirs.contains(&canon) {
            continue;
        }
        seen_dirs.push(canon);
        for p in list_dir(d) {
            let name = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            let Ok(lm) = std::fs::symlink_metadata(&p) else { continue };
            if lm.is_dir() {
                if name.ends_with(".wants") || name.ends_with(".requires") || name.ends_with(".upholds") {
                    for l in list_dir(&p) {
                        let ln = l.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
                        if unit_type(&ln).is_some_and(|t| types.iter().any(|x| x == t)) {
                            let target = std::fs::read_link(&l).ok().map(|t| t.display().to_string());
                            out.insert(
                                l.display().to_string(),
                                Fp {
                                    kind: "link".into(),
                                    hash: 0,
                                    link: target,
                                    mtime: 0,
                                    size: 0,
                                    ino: 0,
                                    settings: UnitSettings::default(),
                                },
                            );
                        }
                    }
                } else if let Some(unit) = name.strip_suffix(".d")
                    && unit_type(unit).is_some_and(|t| types.iter().any(|x| x == t))
                {
                    for f in list_dir(&p).into_iter().filter(|f| f.extension().is_some_and(|e| e == "conf")) {
                        if let Some(fp) = fingerprint(&f, "dropin", prev) {
                            out.insert(f.display().to_string(), fp);
                        }
                    }
                }
                continue;
            }
            if unit_type(&name).is_some_and(|t| types.iter().any(|x| x == t))
                && let Some(fp) = fingerprint(&p, "unit", prev)
            {
                out.insert(p.display().to_string(), fp);
            }
        }
    }
    out
}

fn fingerprint(p: &Path, kind: &str, prev: &BTreeMap<String, Fp>) -> Option<Fp> {
    let lm = std::fs::symlink_metadata(p).ok()?;
    let link = lm.file_type().is_symlink().then(|| std::fs::read_link(p).ok().map(|t| t.display().to_string())).flatten();
    let m = std::fs::metadata(p).ok();
    let (mtime, size, ino) = m
        .as_ref()
        .map(|m| (m.mtime().saturating_mul(1_000_000_000).saturating_add(m.mtime_nsec()), m.size(), m.ino()))
        .unwrap_or((0, 0, 0));
    let key = p.display().to_string();
    if let Some(old) = prev.get(&key)
        && old.mtime == mtime
        && old.size == size
        && old.ino == ino
        && old.link == link
    {
        return Some(old.clone());
    }
    // Not a plain read: users write to ~/.config/systemd/user.
    let text = if link.as_deref() == Some("/dev/null") { String::new() } else { read_user_text(p).unwrap_or_default() };
    Some(Fp { kind: kind.into(), hash: fnv1a64(text.as_bytes()), link, mtime, size, ino, settings: parse_unit(&text) })
}

/// All unit directories (system, user-global and per-user).
pub fn unit_dirs(include_user_homes: bool) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = SYSTEM_UNIT_DIRS.iter().chain(USER_UNIT_DIRS).map(PathBuf::from).collect();
    if include_user_homes {
        for (_, home) in user_homes() {
            v.push(home.join(".config/systemd/user"));
        }
    }
    v
}

fn suspicious_exec(s: &UnitSettings) -> bool {
    s.exec_start.iter().any(|e| {
        let bin = e.split_whitespace().next().unwrap_or("");
        ["/tmp/", "/dev/shm/", "/var/tmp/", "/home/", "/root/"].iter().any(|p| bin.starts_with(p))
            || e.contains("curl ")
            || e.contains("wget ")
            || e.contains("base64 -d")
            || e.contains("/dev/tcp/")
    })
}

fn is_user_unit(path: &str) -> bool {
    path.contains("/systemd/user")
}

/// Diff two unit-file baselines into events.
pub fn diff_units(old: &BTreeMap<String, Fp>, new: &BTreeMap<String, Fp>, privacy: &PrivacyPolicy, module: &str) -> Vec<Event> {
    let mut out = Vec::new();
    let unit_name = |path: &str| -> String { Path::new(path).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default() };
    let ev = |action: &str, path: &str, fp: &Fp, sev: Severity| -> Event {
        let (name, unit_for_dropin) = match fp.kind.as_str() {
            "dropin" => {
                let parent =
                    Path::new(path).parent().and_then(|p| p.file_name()).map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
                (parent.trim_end_matches(".d").to_string(), true)
            }
            _ => (unit_name(path), false),
        };
        let exec = fp.settings.exec_start.first().cloned();
        let mut e = Event::new(module, EventCategory::Service, action).severity(sev).outcome(Outcome::Success).source(EventSource {
            kind: "unit_files".into(),
            name: Some(path.to_string()),
            ..Default::default()
        });
        e.service = Some(ServiceInfo {
            name: name.clone(),
            exe: privacy.apply_cmdline(exec),
            account: fp.settings.user.clone(),
            ..Default::default()
        });
        e.fields.insert("unit_path".into(), path.into());
        if !fp.settings.exec_start.is_empty() {
            let all: Vec<String> = fp.settings.exec_start.iter().filter_map(|x| privacy.apply_cmdline(Some(x.clone()))).collect();
            e.fields.insert("exec_start".into(), json!(all));
        }
        if unit_for_dropin {
            e.fields.insert("dropin".into(), true.into());
        }
        if is_user_unit(path) {
            e.fields.insert("scope".into(), "user".into());
        }
        e.tags.push("persistence".into());
        e
    };
    let install_sev = |path: &str, fp: &Fp| {
        if suspicious_exec(&fp.settings) {
            Severity::High
        } else if path.starts_with("/usr/lib/") || path.starts_with("/lib/") {
            Severity::Low
        } else {
            Severity::Medium
        }
    };
    for (path, fp) in new {
        match old.get(path) {
            None => match fp.kind.as_str() {
                "link" => {
                    let wanted_by =
                        Path::new(path).parent().and_then(|p| p.file_name()).map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
                    let mut e = ev("service_config_change", path, fp, Severity::Medium);
                    e.fields.insert("change".into(), "enabled".into());
                    e.fields.insert("wanted_by".into(), wanted_by.clone().into());
                    if let Some(t) = &fp.link {
                        e.fields.insert("link_target".into(), t.clone().into());
                    }
                    if let Some(s) = e.service.as_mut() {
                        s.start_type = Some("enabled".into());
                    }
                    e.message = format!("unit {} enabled (wanted by {wanted_by})", unit_name(path));
                    out.push(e);
                }
                "unit" if fp.link.as_deref() == Some("/dev/null") => {
                    let mut e = ev("service_config_change", path, fp, Severity::Medium);
                    e.fields.insert("change".into(), "masked".into());
                    e.message = format!("unit {} masked", unit_name(path));
                    out.push(e);
                }
                _ => {
                    let sev = install_sev(path, fp);
                    let mut e = ev(if fp.kind == "dropin" { "service_config_change" } else { "service_install" }, path, fp, sev);
                    if fp.kind == "dropin" {
                        e.fields.insert("change".into(), "dropin_added".into());
                    }
                    e.message = format!(
                        "{} {} (ExecStart={}, User={})",
                        if fp.kind == "dropin" { "drop-in added for" } else { "unit installed:" },
                        e.service.as_ref().map(|s| s.name.clone()).unwrap_or_default(),
                        e.service.as_ref().and_then(|s| s.exe.clone()).unwrap_or_else(|| "-".into()),
                        fp.settings.user.clone().unwrap_or_else(|| "root".into())
                    );
                    out.push(e);
                }
            },
            Some(o) if o.hash != fp.hash || o.link != fp.link => {
                let mut e =
                    ev("service_config_change", path, fp, if suspicious_exec(&fp.settings) { Severity::High } else { Severity::Medium });
                e.fields.insert("change".into(), "modified".into());
                if o.settings.exec_start != fp.settings.exec_start {
                    let old: Vec<String> = o.settings.exec_start.iter().filter_map(|x| privacy.apply_cmdline(Some(x.clone()))).collect();
                    e.fields.insert("old_exec_start".into(), json!(old));
                }
                if o.settings.user != fp.settings.user {
                    e.fields.insert("old_user".into(), json!(o.settings.user));
                }
                if o.link != fp.link {
                    e.fields.insert("old_link_target".into(), json!(o.link));
                    e.fields.insert("link_target".into(), json!(fp.link));
                }
                e.message = format!("unit file changed: {path}");
                out.push(e);
            }
            _ => {}
        }
    }
    for (path, fp) in old {
        if new.contains_key(path) {
            continue;
        }
        let (action, change, msg) = match fp.kind.as_str() {
            "link" => ("service_config_change", "disabled", format!("unit {} disabled", unit_name(path))),
            "dropin" => ("service_config_change", "dropin_removed", format!("drop-in removed: {path}")),
            _ => ("service_delete", "removed", format!("unit file removed: {path}")),
        };
        let mut e = ev(action, path, fp, Severity::Low);
        e.fields.insert("change".into(), change.into());
        e.message = msg;
        out.push(e);
    }
    out
}

// ---------------------------------------------------------------------------
// Unit states
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct UnitState {
    pub unit: String,
    #[serde(default)]
    pub load: String,
    #[serde(default)]
    pub active: String,
    #[serde(default)]
    pub sub: String,
    #[serde(default)]
    pub description: String,
}

pub fn parse_list_units(json_text: &str) -> Vec<UnitState> {
    serde_json::from_str(json_text).unwrap_or_default()
}

async fn systemctl_json(args: &[&str]) -> Result<String, CollectorError> {
    let bin = which("systemctl").ok_or_else(|| CollectorError::Unavailable("systemctl not found".into()))?;
    let out = tokio::time::timeout(Duration::from_secs(30), tokio::process::Command::new(bin).args(args).kill_on_drop(true).output())
        .await
        .map_err(|_| CollectorError::other("systemctl timed out"))??;
    if !out.status.success() {
        return Err(CollectorError::other(format!("systemctl {:?} failed: {}", args, String::from_utf8_lossy(&out.stderr).trim())));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

pub async fn list_units(types: &str) -> Result<Vec<UnitState>, CollectorError> {
    let t = format!("--type={types}");
    Ok(parse_list_units(&systemctl_json(&["list-units", "--all", "--output=json", "--no-pager", "--plain", &t]).await?))
}

fn state_word(active: &str, sub: &str) -> String {
    match active {
        "active" if sub == "running" || sub == "listening" || sub == "waiting" => "running".into(),
        "active" => sub.to_string(),
        "inactive" => "stopped".into(),
        "activating" => "starting".into(),
        "deactivating" => "stopping".into(),
        other => other.to_string(),
    }
}

/// Diff unit states into service_start / service_stop / service_failed.
pub fn diff_states(old: &HashMap<String, UnitState>, new: &[UnitState], module: &str) -> Vec<Event> {
    let mut out = Vec::new();
    for u in new {
        let prev = old.get(&u.unit);
        let prev_active = prev.map(|p| p.active.as_str()).unwrap_or("inactive");
        if prev.is_some_and(|p| p.active == u.active && p.sub == u.sub) {
            continue;
        }
        let action = match (prev_active, u.active.as_str()) {
            (p, "failed") if p != "failed" => "service_failed",
            (p, "active") if p != "active" => "service_start",
            ("active" | "deactivating", "inactive") => "service_stop",
            _ => continue,
        };
        let mut e = Event::new(module, EventCategory::Service, action)
            .severity(if action == "service_failed" { Severity::Medium } else { Severity::Info })
            .outcome(if action == "service_failed" { Outcome::Failure } else { Outcome::Success })
            .message(format!("{action} {} ({} → {}/{})", u.unit, prev_active, u.active, u.sub))
            .source(EventSource { kind: "systemctl".into(), name: Some(u.unit.clone()), ..Default::default() });
        e.service = Some(ServiceInfo {
            name: u.unit.clone(),
            display_name: (!u.description.is_empty()).then(|| u.description.clone()),
            state: Some(state_word(&u.active, &u.sub)),
            previous_state: prev.map(|p| state_word(&p.active, &p.sub)),
            ..Default::default()
        });
        e.fields.insert("sub_state".into(), u.sub.clone().into());
        out.push(e);
    }
    out
}

// ---------------------------------------------------------------------------
// Collector
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Config {
    pub poll_interval_secs: u64,
    pub unit_types: Vec<String>,
    pub watch_states: bool,
    pub watch_unit_files: bool,
    pub include_user_units: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            poll_interval_secs: 10,
            unit_types: vec!["service".into(), "socket".into(), "path".into()],
            watch_states: true,
            watch_unit_files: true,
            include_user_units: true,
        }
    }
}

pub struct Systemd;

fn systemd_running() -> bool {
    Path::new("/run/systemd/system").is_dir()
}

#[async_trait]
impl Collector for Systemd {
    fn manifest(&self) -> ModuleManifest {
        let mut m = manifest(
            ID,
            "systemd units",
            "Unit state changes (service_start/stop/failed) from systemctl JSON output and persistence-relevant unit \
             file changes (new units, modified ExecStart/User, drop-ins, enable/disable/mask).",
        );
        m.config_schema = json!({
            "type": "object",
            "properties": {
                "poll_interval_secs": {"type": "integer", "minimum": 2, "maximum": 600, "default": 10},
                "unit_types": {"type": "array", "items": {"type": "string", "enum": ["service", "socket", "path", "mount", "target"]}, "default": ["service", "socket", "path"]},
                "watch_states": {"type": "boolean", "default": true},
                "watch_unit_files": {"type": "boolean", "default": true},
                "include_user_units": {"type": "boolean", "default": true}
            },
            "additionalProperties": false
        });
        m.default_settings = json!({"poll_interval_secs": 10, "unit_types": ["service", "socket", "path"], "watch_states": true, "watch_unit_files": true, "include_user_units": true});
        m.enabled_by_default = true;
        m.capabilities = vec!["service.state".into(), "service.unit_files".into(), "service.user_units".into(), "service.inventory".into()];
        m.permissions = vec!["exec:systemctl".into(), "read:/etc/systemd, /usr/lib/systemd, ~/.config/systemd".into()];
        m.docs = DOCS.into();
        m
    }

    async fn probe(&self, env: &ProbeEnv) -> Vec<Capability> {
        let cfg: Config = parse_settings(&env.settings).unwrap_or_default();
        if !systemd_running() {
            let d = "systemd is not the init system (/run/systemd/system missing)";
            return ["service.state", "service.unit_files", "service.user_units", "service.inventory"]
                .iter()
                .map(|c| Capability::unavailable(*c, d))
                .collect();
        }
        let state = match list_units("service").await {
            Ok(_) => Capability::limited(
                "service.state",
                "systemctl",
                format!("state polled every {}s: very short-lived runs are only seen by linux.journald", cfg.poll_interval_secs),
            ),
            Err(e) => Capability::unavailable("service.state", e.to_string()),
        };
        let inv = if state.status == ilios_core::CapabilityStatus::Unavailable {
            Capability::unavailable("service.inventory", state.detail.clone())
        } else {
            Capability::supported("service.inventory", "systemctl")
        };
        let root = crate::util::euid() == 0;
        vec![
            state,
            Capability::supported("service.unit_files", "unit_files"),
            if root {
                Capability::supported("service.user_units", "unit_files")
            } else {
                Capability::limited("service.user_units", "unit_files", "not root: other users' ~/.config/systemd/user may be unreadable")
                    .privileged()
            },
            inv,
        ]
    }

    async fn run(&self, ctx: CollectorContext) -> Result<(), CollectorError> {
        let cfg: Config = parse_settings(&ctx.settings)?;
        if !systemd_running() {
            return Err(CollectorError::Unavailable("systemd is not running".into()));
        }
        let types = cfg.unit_types.join(",");
        let interval = Duration::from_secs(cfg.poll_interval_secs.clamp(2, 600));
        let state = StateFile::new(&ctx.state_dir, "systemd-units.json");
        let had_baseline = state.exists();
        let mut files: BTreeMap<String, Fp> = state.load().unwrap_or_default();
        let mut states: Option<HashMap<String, UnitState>> = None;
        let mut first = true;
        ctx.health.healthy();
        loop {
            if cfg.watch_states {
                match list_units(&types).await {
                    Ok(units) => {
                        if let Some(old) = &states {
                            for ev in diff_states(old, &units, ID) {
                                ctx.sink.emit(ev).await?;
                            }
                        }
                        states = Some(units.into_iter().map(|u| (u.unit.clone(), u)).collect());
                    }
                    Err(e) => ctx.health.error(e.to_string()),
                }
            }
            if cfg.watch_unit_files {
                let dirs = unit_dirs(cfg.include_user_units);
                let prev = files.clone();
                let t = cfg.unit_types.clone();
                let scanned = tokio::task::spawn_blocking(move || scan_units(&dirs, &t, &prev)).await.map_err(CollectorError::other)?;
                if !first || had_baseline {
                    for ev in diff_units(&files, &scanned, &ctx.privacy, ID) {
                        ctx.sink.emit(ev).await?;
                    }
                }
                if (scanned != files || first)
                    && let Err(e) = state.save(&scanned)
                {
                    ctx.health.error(format!("cannot persist unit baseline: {e}"));
                }
                files = scanned;
            }
            first = false;
            if !sleep_or_cancel(&ctx.cancel, interval).await {
                return Ok(());
            }
        }
    }
}

#[async_trait]
impl ServiceMonitor for Systemd {
    async fn list_services(&self) -> Result<Vec<ServiceInfo>, CollectorError> {
        let units = list_units("service").await?;
        let files: Vec<Value> =
            serde_json::from_str(&systemctl_json(&["list-unit-files", "--type=service", "--output=json", "--no-pager"]).await?)
                .unwrap_or_default();
        let enable: HashMap<String, String> =
            files.iter().filter_map(|f| Some((f.get("unit_file")?.as_str()?.to_string(), f.get("state")?.as_str()?.to_string()))).collect();
        Ok(units
            .into_iter()
            .map(|u| ServiceInfo {
                start_type: enable.get(&u.unit).cloned(),
                state: Some(state_word(&u.active, &u.sub)),
                display_name: (!u.description.is_empty()).then(|| u.description.clone()),
                name: u.unit,
                ..Default::default()
            })
            .collect())
    }
}

const DOCS: &str = r#"# linux.systemd

**Unit states.** `systemctl list-units --all --output=json` is polled every
`poll_interval_secs` and diffed: a unit becoming `active` → `service_start`,
`active` → `inactive` → `service_stop`, entering `failed` → `service_failed`
(`service.state`, `service.previous_state`). Units that start and stop
between two polls are only visible in the journal (`linux.journald` reports
`Started`/`Stopped`/`Failed` records), so this capability is `limited`.

**Unit files (persistence).** `/etc/systemd/system`, `/run/systemd/system`,
`/usr/local/lib/systemd/system`, `/usr/lib/systemd/system`,
`/etc/systemd/user`, `/usr/lib/systemd/user` and every user's
`~/.config/systemd/user` are scanned (unit files, `*.d/*.conf` drop-ins and
`*.wants`/`*.requires` symlinks). The baseline is persisted, so changes made
while the agent was stopped are reported at the next start.

| Change | Event |
|--------|-------|
| new unit file | `service_install` (`service.exe` = first ExecStart, `service.account` = User, `fields.exec_start`) |
| changed unit file | `service_config_change` (`fields.change=modified`, `old_exec_start`, `old_user`) |
| drop-in added/removed | `service_config_change` (`dropin_added` / `dropin_removed`) |
| symlink in `*.wants` added/removed | `service_config_change` (`enabled` / `disabled`, `fields.wanted_by`) |
| unit linked to /dev/null | `service_config_change` (`masked`) |
| unit file removed | `service_delete` |

All unit-file events are tagged `persistence`; units in `/etc` or user
directories are `medium`, package units in `/usr/lib` `low`, and an ExecStart
in `/tmp`, `/dev/shm`, `/var/tmp`, home directories or using
curl/wget/base64/`/dev/tcp` is `high`. Timers (`*.timer`) are reported by
`linux.cron`."#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_parsing() {
        let s = parse_unit(
            "[Unit]\nDescription=x\n[Service]\nType=simple\nExecStart=-/usr/bin/foo \\\n  --flag\nUser=nobody\n# ExecStart=/bad\n",
        );
        assert_eq!(s.exec_start, vec!["/usr/bin/foo --flag"]);
        assert_eq!(s.user.as_deref(), Some("nobody"));
        let s = parse_unit("[Service]\nExecStart=\nExecStart=/opt/new\n");
        assert_eq!(s.exec_start, vec!["/opt/new"]);
        let t = parse_unit("[Timer]\nOnCalendar=*-*-* 03:00:00\nOnBootSec=5min\nUnit=backup.service\n");
        assert_eq!(t.timer, vec!["OnCalendar=*-*-* 03:00:00", "OnBootSec=5min"]);
        assert_eq!(t.unit.as_deref(), Some("backup.service"));
    }

    #[test]
    fn state_diffs() {
        let u = |n: &str, a: &str, s: &str| UnitState {
            unit: n.into(),
            load: "loaded".into(),
            active: a.into(),
            sub: s.into(),
            description: String::new(),
        };
        let old: HashMap<String, UnitState> =
            [u("a.service", "inactive", "dead"), u("b.service", "active", "running"), u("c.service", "active", "running")]
                .into_iter()
                .map(|x| (x.unit.clone(), x))
                .collect();
        let new = vec![
            u("a.service", "active", "running"),
            u("b.service", "inactive", "dead"),
            u("c.service", "failed", "failed"),
            u("d.service", "activating", "start"),
        ];
        let evs = diff_states(&old, &new, ID);
        let acts: Vec<(&str, &str)> = evs.iter().map(|e| (e.service.as_ref().unwrap().name.as_str(), e.action.as_str())).collect();
        assert_eq!(acts, vec![("a.service", "service_start"), ("b.service", "service_stop"), ("c.service", "service_failed")]);
        assert_eq!(evs[2].service.as_ref().unwrap().previous_state.as_deref(), Some("running"));
        let parsed = parse_list_units(
            r#"[{"unit":"ssh.service","load":"loaded","active":"active","sub":"running","description":"OpenBSD Secure Shell server"}]"#,
        );
        assert_eq!(parsed[0].unit, "ssh.service");
    }

    #[test]
    fn unit_file_diffs() {
        let root = std::env::temp_dir().join(format!("ilios-units-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let sys = root.join("etc/systemd/system");
        std::fs::create_dir_all(sys.join("multi-user.target.wants")).unwrap();
        let dirs = vec![sys.clone()];
        let types = vec!["service".to_string()];
        let p = PrivacyPolicy::default();
        let base = scan_units(&dirs, &types, &BTreeMap::new());
        std::fs::write(sys.join("evil.service"), "[Service]\nExecStart=/tmp/.x/run --quiet\nUser=root\n").unwrap();
        std::os::unix::fs::symlink(sys.join("evil.service"), sys.join("multi-user.target.wants/evil.service")).unwrap();
        let s1 = scan_units(&dirs, &types, &base);
        let evs = diff_units(&base, &s1, &p, ID);
        let inst = evs.iter().find(|e| e.action == "service_install").expect("install");
        assert_eq!(inst.severity, Severity::High);
        assert_eq!(inst.service.as_ref().unwrap().exe.as_deref(), Some("/tmp/.x/run --quiet"));
        assert_eq!(inst.service.as_ref().unwrap().account.as_deref(), Some("root"));
        assert!(evs.iter().any(|e| e.fields.get("change").and_then(|c| c.as_str()) == Some("enabled")));
        std::fs::create_dir_all(sys.join("evil.service.d")).unwrap();
        std::fs::write(sys.join("evil.service.d/override.conf"), "[Service]\nExecStart=\nExecStart=/usr/bin/true\n").unwrap();
        std::fs::write(sys.join("evil.service"), "[Service]\nExecStart=/usr/bin/sleep 1000\n").unwrap();
        let s2 = scan_units(&dirs, &types, &s1);
        let evs = diff_units(&s1, &s2, &p, ID);
        let m = evs.iter().find(|e| e.fields.get("change").and_then(|c| c.as_str()) == Some("modified")).expect("modified");
        assert_eq!(m.fields["old_exec_start"], json!(["/tmp/.x/run --quiet"]));
        assert!(evs.iter().any(|e| e.fields.get("change").and_then(|c| c.as_str()) == Some("dropin_added")));
        std::fs::remove_file(sys.join("multi-user.target.wants/evil.service")).unwrap();
        std::fs::remove_dir_all(sys.join("evil.service.d")).unwrap();
        std::fs::remove_file(sys.join("evil.service")).unwrap();
        let s3 = scan_units(&dirs, &types, &s2);
        let acts: Vec<String> = diff_units(&s2, &s3, &p, ID)
            .into_iter()
            .map(|e| format!("{}:{}", e.action, e.fields.get("change").and_then(|c| c.as_str()).unwrap_or("")))
            .collect();
        assert!(acts.contains(&"service_delete:removed".to_string()), "{acts:?}");
        assert!(acts.contains(&"service_config_change:disabled".to_string()));
        assert!(acts.contains(&"service_config_change:dropin_removed".to_string()));
        std::fs::remove_dir_all(&root).ok();
    }
}
