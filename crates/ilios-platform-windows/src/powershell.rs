//! `windows.powershell` — PowerShell logging posture. The events themselves
//! (4103 / 4104 / 400 / 403 / 600) are collected by `windows.eventlog`; this
//! module reports whether they will be produced and how to fix it, and
//! emits `config_change` when the effective logging policy changes.

use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;
use ilios_core::{Capability, Collector, CollectorContext, CollectorError, EventCategory, ModuleManifest, ProbeEnv, Severity};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::eventlog::api::probe_channel;
use crate::eventlog::normalize::PSOP;
use crate::reg::{RegKey, View, read_dword, read_string};
use crate::util;

pub(crate) const ID: &str = "windows.powershell";

const POLICY_ROOTS: &[&str] = &[
    r"HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell",
    r"HKCU\SOFTWARE\Policies\Microsoft\Windows\PowerShell",
    r"HKLM\SOFTWARE\Policies\Microsoft\PowerShellCore",
    r"HKCU\SOFTWARE\Policies\Microsoft\PowerShellCore",
];

/// Effective PowerShell logging posture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub(crate) struct Posture {
    pub script_block_logging: bool,
    pub script_block_invocation_logging: bool,
    pub module_logging: bool,
    pub module_names: Vec<String>,
    pub transcription: bool,
    pub transcript_dir: Option<String>,
    pub execution_policy: Option<String>,
    /// Policy-enforced execution policy (GPO), if any.
    pub execution_policy_gpo: Option<String>,
    /// Windows PowerShell 2.0 engine registered (allows logging bypass via `-version 2`).
    pub v2_engine: bool,
    /// Where each setting came from (`HKLM\...`).
    pub sources: BTreeMap<String, String>,
}

/// Read the posture from the registry.
pub(crate) fn read_posture() -> Posture {
    let mut p = Posture::default();
    for root in POLICY_ROOTS {
        let flag = |sub: &str, name: &str| read_dword(&format!(r"{root}\{sub}"), name) == Some(1);
        if !p.script_block_logging && flag("ScriptBlockLogging", "EnableScriptBlockLogging") {
            p.script_block_logging = true;
            p.sources.insert("script_block_logging".into(), format!(r"{root}\ScriptBlockLogging"));
        }
        if flag("ScriptBlockLogging", "EnableScriptBlockInvocationLogging") {
            p.script_block_invocation_logging = true;
        }
        if !p.module_logging && flag("ModuleLogging", "EnableModuleLogging") {
            p.module_logging = true;
            p.sources.insert("module_logging".into(), format!(r"{root}\ModuleLogging"));
            if let Ok(k) = RegKey::open(&format!(r"{root}\ModuleLogging\ModuleNames"), View::Native64) {
                p.module_names = k.values().unwrap_or_default().into_iter().map(|(n, _)| n).collect();
            }
        }
        if !p.transcription && flag("Transcription", "EnableTranscripting") {
            p.transcription = true;
            p.transcript_dir = read_string(&format!(r"{root}\Transcription"), "OutputDirectory");
            p.sources.insert("transcription".into(), format!(r"{root}\Transcription"));
        }
        if p.execution_policy_gpo.is_none() && read_dword(root, "EnableScripts").is_some() {
            p.execution_policy_gpo = read_string(root, "ExecutionPolicy");
        }
    }
    p.execution_policy = read_string(r"HKLM\SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell", "ExecutionPolicy");
    p.v2_engine =
        read_string(r"HKLM\SOFTWARE\Microsoft\PowerShell\1\PowerShellEngine", "PowerShellVersion").is_some_and(|v| v.starts_with("2."));
    p
}

const SBL_FIX: &str = "enable 'Turn on PowerShell Script Block Logging' (Computer Configuration > Administrative Templates > Windows Components > Windows PowerShell) or, as Administrator: New-Item 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging' -Force | Set-ItemProperty -Name EnableScriptBlockLogging -Value 1";
const ML_FIX: &str = "enable 'Turn on Module Logging' with module name '*' or, as Administrator: New-Item 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ModuleLogging\\ModuleNames' -Force | New-ItemProperty -Name '*' -Value '*'; Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ModuleLogging' -Name EnableModuleLogging -Value 1";
const V2_FIX: &str =
    "remove the engine as Administrator: Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root";

/// Capabilities derived from a posture (pure, unit-tested).
pub(crate) fn capabilities(p: &Posture, channel_readable: Option<String>) -> Vec<Capability> {
    let mut caps = Vec::new();
    caps.push(match &channel_readable {
        None => Capability::supported("powershell.operational_channel", "eventlog"),
        Some(e) => Capability::unavailable("powershell.operational_channel", e.clone()),
    });
    caps.push(if p.script_block_logging {
        Capability::supported(
            "powershell.script_block_logging",
            format!("policy: {}", p.sources.get("script_block_logging").cloned().unwrap_or_default()),
        )
    } else {
        Capability::limited(
            "powershell.script_block_logging",
            "auto-logging",
            format!("policy not enabled: only script blocks PowerShell itself flags as suspicious are logged (4104 warning); {SBL_FIX}"),
        )
    });
    caps.push(if p.module_logging {
        Capability::supported("powershell.module_logging", format!("modules: {}", p.module_names.join(", ")))
    } else {
        Capability::unavailable("powershell.module_logging", format!("policy not enabled (no 4103 events); {ML_FIX}"))
    });
    caps.push(if p.transcription {
        Capability::supported(
            "powershell.transcription",
            format!("directory: {}", p.transcript_dir.clone().unwrap_or_else(|| "user Documents".into())),
        )
    } else {
        Capability::unavailable(
            "powershell.transcription",
            "policy 'Turn on PowerShell Transcription' not enabled (optional; transcripts are files, not collected by ILIOS)",
        )
    });
    caps.push(if p.v2_engine {
        Capability::limited(
            "powershell.downgrade_protection",
            "registry",
            format!(
                "Windows PowerShell 2.0 engine is registered: `powershell -version 2` bypasses script block logging and AMSI; {V2_FIX}"
            ),
        )
    } else {
        Capability::supported("powershell.downgrade_protection", "PowerShell 2.0 engine not registered")
    });
    caps
}

fn channel_problem() -> Option<String> {
    let c = probe_channel(PSOP);
    if !c.exists {
        return Some(format!("{PSOP} does not exist"));
    }
    if c.enabled == Some(false) {
        return Some(format!("{PSOP} is disabled; enable as Administrator: wevtutil sl \"{PSOP}\" /e:true"));
    }
    match c.readable {
        Ok(()) => None,
        Err(code) => Some(format!("{PSOP}: {}", util::win32_error_text(code))),
    }
}

/// Semantic changes between two postures.
pub(crate) fn diff_events(old: &Posture, new: &Posture) -> Vec<ilios_core::Event> {
    let mut out = Vec::new();
    let pairs: [(&str, bool, bool); 4] = [
        ("script_block_logging", old.script_block_logging, new.script_block_logging),
        ("module_logging", old.module_logging, new.module_logging),
        ("transcription", old.transcription, new.transcription),
        ("v2_engine", old.v2_engine, new.v2_engine),
    ];
    for (name, o, n) in pairs {
        if o == n {
            continue;
        }
        let weakened = if name == "v2_engine" { n } else { !n };
        out.push(
            util::event(ID, EventCategory::Configuration, "config_change", "polling", "registry")
                .severity(if weakened { Severity::Medium } else { Severity::Info })
                .tag("powershell")
                .tag(if weakened { "defense_evasion" } else { "hardening" })
                .field("setting", name)
                .field("old_value", o)
                .field("new_value", n)
                .message(format!("PowerShell {name} {}", if n { "enabled" } else { "disabled" })),
        );
    }
    if old.execution_policy != new.execution_policy || old.execution_policy_gpo != new.execution_policy_gpo {
        out.push(
            util::event(ID, EventCategory::Configuration, "config_change", "polling", "registry")
                .severity(Severity::Low)
                .tag("powershell")
                .field("setting", "execution_policy")
                .field("old_value", json!([old.execution_policy, old.execution_policy_gpo]))
                .field("new_value", json!([new.execution_policy, new.execution_policy_gpo]))
                .message(format!(
                    "PowerShell execution policy changed to {}",
                    new.execution_policy_gpo.clone().or(new.execution_policy.clone()).unwrap_or_default()
                )),
        );
    }
    out
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    interval_secs: u64,
}

fn default_settings() -> serde_json::Value {
    json!({ "interval_secs": 300 })
}

const DOCS: &str = r#"# windows.powershell

PowerShell activity is collected by `windows.eventlog` from
`Microsoft-Windows-PowerShell/Operational` (4103 module logging, 4104 script
blocks with indicator tags) and `Windows PowerShell` (400/403/600). This
module tells you whether those events will exist:

| capability | meaning |
|---|---|
| `powershell.operational_channel` | channel enabled and readable |
| `powershell.script_block_logging` | GPO *Turn on PowerShell Script Block Logging* (HKLM/HKCU, Windows PowerShell and PowerShell 7 policy keys); without it only script blocks PowerShell flags as suspicious are logged |
| `powershell.module_logging` | GPO *Turn on Module Logging* (4103) |
| `powershell.transcription` | GPO *Turn on PowerShell Transcription* (informational) |
| `powershell.downgrade_protection` | the PowerShell 2.0 engine (no logging, no AMSI) is not registered |

Each limitation carries the exact remediation. While running, the module
re-reads the posture every `interval_secs` and emits `config_change`
(`fields.setting`, `old_value`, `new_value`) when logging is turned on or
off, the v2 engine appears, or the execution policy changes. It is the
authority for these policy keys (they are not in the `windows.registry`
defaults). No elevation needed.
"#;

/// PowerShell logging posture monitor.
#[derive(Debug, Default)]
pub struct PowerShellCollector;

#[async_trait]
impl Collector for PowerShellCollector {
    fn manifest(&self) -> ModuleManifest {
        util::manifest(util::ManifestSpec {
            id: ID,
            name: "PowerShell logging posture",
            description: "Checks PowerShell script block / module logging, transcription and v2 engine presence; reports remediation and posture changes.",
            schema: json!({
                "type": "object",
                "additionalProperties": false,
                "properties": { "interval_secs": { "type": "integer", "minimum": 10, "maximum": 86400 } }
            }),
            defaults: default_settings(),
            enabled_by_default: true,
            capabilities: &[
                "powershell.operational_channel",
                "powershell.script_block_logging",
                "powershell.module_logging",
                "powershell.transcription",
                "powershell.downgrade_protection",
            ],
            permissions: &["registry:read"],
            docs: DOCS,
        })
    }

    async fn probe(&self, _env: &ProbeEnv) -> Vec<Capability> {
        tokio::task::spawn_blocking(|| capabilities(&read_posture(), channel_problem())).await.unwrap_or_default()
    }

    async fn run(&self, ctx: CollectorContext) -> Result<(), CollectorError> {
        let s: Settings = util::parse_settings(&default_settings(), &ctx.settings)?;
        let interval = Duration::from_secs(s.interval_secs.max(10));
        let mut prev: Option<Posture> = None;
        loop {
            let (p, chan) = tokio::task::spawn_blocking(|| (read_posture(), channel_problem())).await.map_err(CollectorError::other)?;
            if let Some(old) = &prev {
                for ev in diff_events(old, &p) {
                    ctx.sink.emit(ev).await?;
                }
            }
            let weak: Vec<String> = capabilities(&p, chan)
                .into_iter()
                .filter(|c| c.status != ilios_core::CapabilityStatus::Supported && c.id != "powershell.transcription")
                .map(|c| c.id)
                .collect();
            if weak.is_empty() {
                ctx.health.healthy()
            } else {
                ctx.health.degraded(format!("logging gaps: {}", weak.join(", ")))
            }
            prev = Some(p);
            if util::sleep_or_cancel(&ctx.cancel, interval).await {
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ilios_core::CapabilityStatus;

    #[test]
    fn capabilities_and_remediation() {
        let p = Posture { v2_engine: true, ..Default::default() };
        let caps = capabilities(&p, None);
        let get = |id: &str| caps.iter().find(|c| c.id == id).unwrap();
        assert_eq!(get("powershell.script_block_logging").status, CapabilityStatus::Limited);
        assert!(get("powershell.script_block_logging").detail.contains("EnableScriptBlockLogging"));
        assert_eq!(get("powershell.module_logging").status, CapabilityStatus::Unavailable);
        assert!(get("powershell.downgrade_protection").detail.contains("MicrosoftWindowsPowerShellV2Root"));
        let on = Posture { script_block_logging: true, module_logging: true, ..Default::default() };
        let caps = capabilities(&on, Some("disabled".into()));
        assert_eq!(caps.iter().find(|c| c.id == "powershell.script_block_logging").unwrap().status, CapabilityStatus::Supported);
        assert_eq!(caps[0].status, CapabilityStatus::Unavailable);
    }

    #[test]
    fn posture_changes() {
        let a = Posture { script_block_logging: true, ..Default::default() };
        let b = Posture { v2_engine: true, ..Default::default() };
        let evs = diff_events(&a, &b);
        assert_eq!(evs.len(), 2);
        assert!(evs.iter().all(|e| e.severity == Severity::Medium));
    }

    #[test]
    fn live_posture_reads() {
        let _ = read_posture();
        assert!(channel_problem().is_none(), "PowerShell/Operational is readable on the dev host");
    }
}
