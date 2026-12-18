//! `windows.defender` — Microsoft Defender Antivirus status through WMI
//! (`root\Microsoft\Windows\Defender`, `MSFT_MpComputerStatus`).

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ilios_core::{Capability, Collector, CollectorContext, CollectorError, Event, EventCategory, ModuleManifest, ProbeEnv, Severity};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::com::{WmiError, with_com, wmi_query};
use crate::util;

pub(crate) const ID: &str = "windows.defender";
const NAMESPACE: &str = r"ROOT\Microsoft\Windows\Defender";

/// Protection switches: disabling any of them is `protection_disabled`.
const SWITCHES: &[&str] = &[
    "AMServiceEnabled",
    "AntivirusEnabled",
    "AntispywareEnabled",
    "RealTimeProtectionEnabled",
    "BehaviorMonitorEnabled",
    "IoavProtectionEnabled",
    "OnAccessProtectionEnabled",
    "NISEnabled",
    "IsTamperProtected",
];

/// Other reported properties (changes → `config_change`, status only).
const INFO: &[&str] = &[
    "AMRunningMode",
    "AMProductVersion",
    "AntivirusSignatureVersion",
    "AntivirusSignatureAge",
    "AntivirusSignatureLastUpdated",
    "QuickScanAge",
    "FullScanAge",
    "ComputerState",
];

/// Properties whose change is not a configuration change.
const VOLATILE: &[&str] = &[
    "AntivirusSignatureVersion",
    "AntivirusSignatureAge",
    "AntivirusSignatureLastUpdated",
    "QuickScanAge",
    "FullScanAge",
    "AMProductVersion",
    "ComputerState",
];

type Status = BTreeMap<String, Value>;

pub(crate) fn read_status() -> Result<Status, WmiError> {
    let props: Vec<&str> = SWITCHES.iter().chain(INFO).copied().collect();
    let r = with_com(move || Ok(wmi_query(NAMESPACE, &format!("SELECT {} FROM MSFT_MpComputerStatus", props.join(", ")), &props)))
        .map_err(|e| WmiError { hresult: 0, text: e })?;
    let rows = r?;
    rows.into_iter().next().ok_or(WmiError { hresult: 0, text: "MSFT_MpComputerStatus returned no instance".into() })
}

/// Compare two status samples.
pub(crate) fn diff_events(old: &Status, new: &Status, defer_rtp: bool) -> Vec<Event> {
    let mut out = Vec::new();
    for k in SWITCHES {
        let (o, n) = (old.get(*k).and_then(Value::as_bool), new.get(*k).and_then(Value::as_bool));
        match (o, n) {
            (Some(true), Some(false)) => {
                // Defender itself logs 5001 for real-time protection being turned off.
                if defer_rtp && *k == "RealTimeProtectionEnabled" {
                    continue;
                }
                out.push(
                    util::event(ID, EventCategory::Configuration, "protection_disabled", "polling", "MSFT_MpComputerStatus")
                        .severity(Severity::High)
                        .tag("defender")
                        .tag("defense_evasion")
                        .field("setting", *k)
                        .message(format!("Microsoft Defender: {k} turned off")),
                );
            }
            (Some(false), Some(true)) => out.push(
                util::event(ID, EventCategory::Configuration, "config_change", "polling", "MSFT_MpComputerStatus")
                    .severity(Severity::Info)
                    .tag("defender")
                    .field("setting", *k)
                    .field("old_value", false)
                    .field("new_value", true)
                    .message(format!("Microsoft Defender: {k} turned on")),
            ),
            _ => {}
        }
    }
    for k in INFO.iter().filter(|k| !VOLATILE.contains(k)) {
        if let (Some(o), Some(n)) = (old.get(*k), new.get(*k))
            && o != n
        {
            let sev = if *k == "AMRunningMode" && n.as_str().is_some_and(|m| m != "Normal") { Severity::Medium } else { Severity::Low };
            out.push(
                util::event(ID, EventCategory::Configuration, "config_change", "polling", "MSFT_MpComputerStatus")
                    .severity(sev)
                    .tag("defender")
                    .field("setting", *k)
                    .field("old_value", o.clone())
                    .field("new_value", n.clone())
                    .message(format!("Microsoft Defender: {k} changed from {o} to {n}")),
            );
        }
    }
    out
}

/// Periodic status record.
pub(crate) fn status_event(st: &Status, max_signature_age_days: i64) -> Event {
    let off: Vec<&str> = SWITCHES.iter().copied().filter(|k| st.get(*k).and_then(Value::as_bool) == Some(false)).collect();
    let age = st.get("AntivirusSignatureAge").and_then(Value::as_i64);
    let mut ev = util::event(ID, EventCategory::Configuration, "protection_status", "polling", "MSFT_MpComputerStatus")
        .severity(if off.is_empty() { Severity::Info } else { Severity::Medium })
        .tag("defender")
        .field("disabled_components", off.clone())
        .message(if off.is_empty() {
            "Microsoft Defender status: all protection components on".to_string()
        } else {
            format!("Microsoft Defender status: off: {}", off.join(", "))
        });
    for (k, v) in st {
        ev.fields.insert(k.clone(), v.clone());
    }
    if age.is_some_and(|a| a > max_signature_age_days) {
        ev = ev.tag("signatures_outdated").severity(Severity::Medium);
    }
    ev
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    interval_secs: u64,
    status_interval_secs: u64,
    max_signature_age_days: i64,
    /// Leave real-time-protection-off to Defender/Operational 5001 when that
    /// channel is readable.
    defer_to_eventlog: bool,
}

fn default_settings() -> Value {
    json!({ "interval_secs": 60, "status_interval_secs": 3600, "max_signature_age_days": 3, "defer_to_eventlog": true })
}

const DEF_CHANNEL: &str = "Microsoft-Windows-Windows Defender/Operational";

const DOCS: &str = r#"# windows.defender

Polls `MSFT_MpComputerStatus` (WMI namespace
`root\Microsoft\Windows\Defender`) every `interval_secs`:

* any protection switch turning off (service, antivirus, antispyware,
  real-time, behaviour monitoring, IOAV, on-access, NIS, tamper protection)
  emits `protection_disabled` (high); turning back on emits `config_change`.
* `AMRunningMode` changes (e.g. to *Passive Mode* or *EDR Block Mode*) emit
  `config_change`.
* every `status_interval_secs` a `configuration` / `protection_status` event
  carries the full status (signature version and age, scan ages); signatures
  older than `max_signature_age_days` add the tag `signatures_outdated`.

Detections (1116/1117), configuration changes with exact values (5007) and
exclusions come from `Microsoft-Windows-Windows Defender/Operational` via
`windows.eventlog`. With `defer_to_eventlog = true` (default) real-time
protection off is left to Defender 5001 while that channel is readable.

When Defender is not installed or replaced by a third-party antivirus the
namespace or class is missing and the module reports `unavailable` with the
WMI error. Reading works without elevation.
"#;

/// Defender status monitor.
#[derive(Debug, Default)]
pub struct DefenderCollector;

#[async_trait]
impl Collector for DefenderCollector {
    fn manifest(&self) -> ModuleManifest {
        util::manifest(util::ManifestSpec {
            id: ID,
            name: "Microsoft Defender status",
            description: "Microsoft Defender Antivirus protection state via WMI (MSFT_MpComputerStatus) with protection_disabled detection and periodic status.",
            schema: json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "interval_secs": { "type": "integer", "minimum": 10, "maximum": 86400 },
                    "status_interval_secs": { "type": "integer", "minimum": 0, "maximum": 604800, "description": "0 disables the periodic status event." },
                    "max_signature_age_days": { "type": "integer", "minimum": 0, "maximum": 365 },
                    "defer_to_eventlog": { "type": "boolean" }
                }
            }),
            defaults: default_settings(),
            enabled_by_default: true,
            capabilities: &["defender.status", "defender.tamper"],
            permissions: &["wmi:root\\Microsoft\\Windows\\Defender read"],
            docs: DOCS,
        })
    }

    async fn probe(&self, env: &ProbeEnv) -> Vec<Capability> {
        let s: Settings = match util::parse_settings(&default_settings(), &env.settings) {
            Ok(s) => s,
            Err(e) => return vec![Capability::unavailable("defender.status", e.to_string())],
        };
        match tokio::task::spawn_blocking(read_status).await {
            Ok(Ok(st)) => {
                let mode = st.get("AMRunningMode").and_then(Value::as_str).unwrap_or("unknown").to_string();
                vec![
                    Capability::supported("defender.status", format!("wmi (AMRunningMode: {mode})")),
                    Capability::limited(
                        "defender.tamper",
                        "polling",
                        format!(
                            "protection switches polled every {} s; a switch turned off and on again between polls is missed (Defender 5001/5004/5007 record them)",
                            s.interval_secs
                        ),
                    ),
                ]
            }
            Ok(Err(e)) => {
                let detail = format!("{e} — Microsoft Defender is not installed, disabled or replaced by another antivirus");
                vec![Capability::unavailable("defender.status", detail.clone()), Capability::unavailable("defender.tamper", detail)]
            }
            Err(e) => vec![Capability::unavailable("defender.status", e.to_string())],
        }
    }

    async fn run(&self, ctx: CollectorContext) -> Result<(), CollectorError> {
        let s: Settings = util::parse_settings(&default_settings(), &ctx.settings)?;
        let interval = Duration::from_secs(s.interval_secs.max(10));
        let mut prev: Option<Status> = None;
        let mut last_status: Option<Instant> = None;
        loop {
            let defer = s.defer_to_eventlog
                && tokio::task::spawn_blocking(|| crate::eventlog::channel_readable(DEF_CHANNEL)).await.unwrap_or(false);
            match tokio::task::spawn_blocking(read_status).await.map_err(CollectorError::other)? {
                Ok(st) => {
                    if let Some(old) = &prev {
                        for ev in diff_events(old, &st, defer) {
                            ctx.sink.emit(ev).await?;
                        }
                    }
                    if s.status_interval_secs > 0 && last_status.is_none_or(|t| t.elapsed() >= Duration::from_secs(s.status_interval_secs))
                    {
                        ctx.sink.emit(status_event(&st, s.max_signature_age_days)).await?;
                        last_status = Some(Instant::now());
                    }
                    prev = Some(st);
                    ctx.health.healthy();
                }
                Err(e) => ctx.health.error(e.to_string()),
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

    fn st(rtp: bool, mode: &str) -> Status {
        let mut s = Status::new();
        for k in SWITCHES {
            s.insert((*k).into(), true.into());
        }
        s.insert("RealTimeProtectionEnabled".into(), rtp.into());
        s.insert("AMRunningMode".into(), mode.into());
        s.insert("AntivirusSignatureAge".into(), 9.into());
        s
    }

    #[test]
    fn transitions() {
        let evs = diff_events(&st(true, "Normal"), &st(false, "Passive Mode"), false);
        assert!(evs.iter().any(|e| e.action == "protection_disabled" && e.fields["setting"] == "RealTimeProtectionEnabled"));
        assert!(
            evs.iter().any(|e| e.action == "config_change" && e.fields["setting"] == "AMRunningMode" && e.severity == Severity::Medium)
        );
        let evs = diff_events(&st(true, "Normal"), &st(false, "Normal"), true);
        assert!(evs.is_empty(), "RTP off deferred to Defender 5001");
        let evs = diff_events(&st(false, "Normal"), &st(true, "Normal"), true);
        assert_eq!(evs[0].action, "config_change");
        let s = status_event(&st(false, "Normal"), 3);
        assert!(s.tags.contains(&"signatures_outdated".to_string()));
        assert_eq!(s.fields["disabled_components"], json!(["RealTimeProtectionEnabled"]));
    }

    #[test]
    fn live_status_or_honest_error() {
        match read_status() {
            Ok(st) => assert!(st.contains_key("AMRunningMode")),
            Err(e) => assert!(e.hresult != 0, "{e}"),
        }
    }
}
