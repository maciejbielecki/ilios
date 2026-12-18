//! `windows.firewall` — Windows Defender Firewall state through
//! `INetFwPolicy2`: per-profile enabled / default actions and the rule set.

use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;
use ilios_core::{Capability, Collector, CollectorContext, CollectorError, Event, EventCategory, ModuleManifest, ProbeEnv, Severity};
use serde::{Deserialize, Serialize};
use serde_json::json;
use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwPolicy2, INetFwRule, NET_FW_PROFILE_TYPE2, NET_FW_PROFILE2_DOMAIN, NET_FW_PROFILE2_PRIVATE, NET_FW_PROFILE2_PUBLIC, NetFwPolicy2,
};
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
use windows::Win32::System::Ole::IEnumVARIANT;
use windows::Win32::System::Variant::VT_DISPATCH;
use windows::core::Interface;

use crate::com::{Var, bstr, with_com};
use crate::util;

pub(crate) const ID: &str = "windows.firewall";
const STATE_FILE: &str = "firewall_baseline.json";

/// Profile-level settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Profile {
    pub enabled: bool,
    pub default_inbound: String,
    pub default_outbound: String,
    pub block_all_inbound: bool,
}

/// One firewall rule (identity = name; names are not unique, so rules are
/// compared as a sorted list per name).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub(crate) struct Rule {
    pub name: String,
    pub direction: String,
    pub action: String,
    pub enabled: bool,
    pub application: Option<String>,
    pub service: Option<String>,
    pub protocol: i32,
    pub local_ports: Option<String>,
    pub remote_ports: Option<String>,
    pub local_addresses: Option<String>,
    pub remote_addresses: Option<String>,
    pub profiles: i32,
    pub grouping: Option<String>,
    pub edge_traversal: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub(crate) struct FwState {
    pub profiles: BTreeMap<String, Profile>,
    pub rules: BTreeMap<String, Vec<Rule>>,
}

fn action_name(a: i32) -> &'static str {
    match a {
        0 => "block",
        1 => "allow",
        _ => "unknown",
    }
}

fn opt(b: windows::core::Result<windows::core::BSTR>) -> Option<String> {
    b.ok().map(|b| bstr(&b)).filter(|s| !s.is_empty() && s != "*")
}

/// Read profiles and rules (blocking).
pub(crate) fn read_state() -> Result<FwState, String> {
    with_com(|| {
        // SAFETY (all COM calls in this closure): valid interfaces on a
        // COM-initialised thread; VARIANTs are owned by `Var` and cleared.
        let pol: INetFwPolicy2 = unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER) }
            .map_err(|e| format!("INetFwPolicy2: {}", util::hresult_text(&e)))?;
        let mut st = FwState::default();
        for (name, p) in [("domain", NET_FW_PROFILE2_DOMAIN), ("private", NET_FW_PROFILE2_PRIVATE), ("public", NET_FW_PROFILE2_PUBLIC)] {
            let p: NET_FW_PROFILE_TYPE2 = p;
            let enabled = unsafe { pol.get_FirewallEnabled(p) }.map_err(|e| format!("FirewallEnabled: {}", util::hresult_text(&e)))?;
            st.profiles.insert(
                name.to_string(),
                Profile {
                    enabled: enabled.0 != 0,
                    default_inbound: unsafe { pol.get_DefaultInboundAction(p) }.map(|a| action_name(a.0)).unwrap_or("unknown").to_string(),
                    default_outbound: unsafe { pol.get_DefaultOutboundAction(p) }
                        .map(|a| action_name(a.0))
                        .unwrap_or("unknown")
                        .to_string(),
                    block_all_inbound: unsafe { pol.get_BlockAllInboundTraffic(p) }.map(|b| b.0 != 0).unwrap_or(false),
                },
            );
        }
        let rules = unsafe { pol.Rules() }.map_err(|e| format!("Rules: {}", util::hresult_text(&e)))?;
        let en: IEnumVARIANT =
            unsafe { rules._NewEnum() }.and_then(|u| u.cast()).map_err(|e| format!("Rules enumerator: {}", util::hresult_text(&e)))?;
        loop {
            let mut v = [windows::Win32::System::Variant::VARIANT::default()];
            let mut got = 0u32;
            let hr = unsafe { en.Next(&mut v, &mut got) };
            let var = Var(std::mem::take(&mut v[0]));
            if hr.is_err() || got == 0 {
                break;
            }
            // SAFETY: reading vt and, for VT_DISPATCH, the pdispVal member.
            let disp = unsafe {
                if var.0.Anonymous.Anonymous.vt != VT_DISPATCH {
                    continue;
                }
                (*var.0.Anonymous.Anonymous.Anonymous.pdispVal).clone()
            };
            let Some(Ok(r)) = disp.map(|d| d.cast::<INetFwRule>()) else { continue };
            let Ok(name) = (unsafe { r.Name() }) else { continue };
            let rule = Rule {
                name: bstr(&name),
                direction: match unsafe { r.Direction() }.map(|d| d.0).unwrap_or(0) {
                    1 => "inbound",
                    2 => "outbound",
                    _ => "unknown",
                }
                .into(),
                action: unsafe { r.Action() }.map(|a| action_name(a.0)).unwrap_or("unknown").into(),
                enabled: unsafe { r.Enabled() }.map(|b| b.0 != 0).unwrap_or(false),
                application: opt(unsafe { r.ApplicationName() }),
                service: opt(unsafe { r.ServiceName() }),
                protocol: unsafe { r.Protocol() }.unwrap_or(256),
                local_ports: opt(unsafe { r.LocalPorts() }),
                remote_ports: opt(unsafe { r.RemotePorts() }),
                local_addresses: opt(unsafe { r.LocalAddresses() }),
                remote_addresses: opt(unsafe { r.RemoteAddresses() }),
                profiles: unsafe { r.Profiles() }.unwrap_or(0),
                grouping: opt(unsafe { r.Grouping() }),
                edge_traversal: unsafe { r.EdgeTraversal() }.map(|b| b.0 != 0).unwrap_or(false),
            };
            st.rules.entry(rule.name.clone()).or_default().push(rule);
        }
        for v in st.rules.values_mut() {
            v.sort();
        }
        Ok(st)
    })
}

fn rule_event(r: &Rule, change: &str, sev: Severity) -> Event {
    let mut ev = util::event(ID, EventCategory::Network, "firewall_rule_change", "polling", "INetFwPolicy2")
        .severity(sev)
        .tag("firewall")
        .field("change", change)
        .field("rule_name", r.name.clone())
        .field("rule_direction", r.direction.clone())
        .field("rule_action", r.action.clone())
        .field("rule_enabled", r.enabled)
        .field("protocol", r.protocol)
        .field("local_ports", r.local_ports.clone())
        .field("remote_addresses", r.remote_addresses.clone())
        .field("application", r.application.clone())
        .field("service", r.service.clone())
        .field("profiles", r.profiles)
        .field("edge_traversal", r.edge_traversal)
        .message(format!("Firewall rule {change}: {} ({} {})", r.name, r.direction, r.action));
    if let Some(app) = &r.application {
        ev = ev.process(ilios_core::ProcessInfo { name: Some(util::basename(app)), exe: Some(app.clone()), ..Default::default() });
    }
    ev
}

fn risky(r: &Rule) -> bool {
    r.enabled && r.direction == "inbound" && r.action == "allow" && r.remote_addresses.is_none()
}

/// Diff firewall states. Rule changes are only reported when `rules` is true.
pub(crate) fn diff_events(old: &FwState, new: &FwState, rules: bool) -> Vec<Event> {
    let mut out = Vec::new();
    for (name, n) in &new.profiles {
        let Some(o) = old.profiles.get(name) else { continue };
        if o.enabled && !n.enabled {
            out.push(
                util::event(ID, EventCategory::Configuration, "protection_disabled", "polling", "INetFwPolicy2")
                    .severity(Severity::High)
                    .tag("firewall")
                    .tag("defense_evasion")
                    .field("profile", name.clone())
                    .message(format!("Windows Firewall disabled for the {name} profile")),
            );
        }
        let mut changed = Vec::new();
        if !o.enabled && n.enabled {
            changed.push("enabled");
        }
        if o.default_inbound != n.default_inbound {
            changed.push("default_inbound");
        }
        if o.default_outbound != n.default_outbound {
            changed.push("default_outbound");
        }
        if o.block_all_inbound != n.block_all_inbound {
            changed.push("block_all_inbound");
        }
        if !changed.is_empty() {
            let sev = if n.default_inbound == "allow" && o.default_inbound != "allow" { Severity::High } else { Severity::Low };
            out.push(
                util::event(ID, EventCategory::Configuration, "config_change", "polling", "INetFwPolicy2")
                    .severity(sev)
                    .tag("firewall")
                    .field("profile", name.clone())
                    .field("changed", changed.clone())
                    .field("enabled", n.enabled)
                    .field("default_inbound", n.default_inbound.clone())
                    .field("default_outbound", n.default_outbound.clone())
                    .message(format!("Windows Firewall {name} profile changed: {}", changed.join(", "))),
            );
        }
    }
    if !rules {
        return out;
    }
    for (_, c) in util::diff_maps(&old.rules, &new.rules) {
        match c {
            util::Change::Added(rs) => {
                for r in rs {
                    out.push(rule_event(r, "added", if risky(r) { Severity::Medium } else { Severity::Low }));
                }
            }
            util::Change::Removed(rs) => {
                for r in rs {
                    out.push(rule_event(r, "deleted", Severity::Low));
                }
            }
            util::Change::Changed { old: o, new: n } => {
                // Report rules present only on one side of the per-name list.
                let gone: Vec<&Rule> = o.iter().filter(|r| !n.contains(r)).collect();
                let added: Vec<&Rule> = n.iter().filter(|r| !o.contains(r)).collect();
                for (i, r) in added.iter().enumerate() {
                    if let Some(prev) = gone.get(i) {
                        let sev = if risky(r) && !risky(prev) { Severity::Medium } else { Severity::Low };
                        let mut ev = rule_event(r, "modified", sev);
                        ev.fields.insert("old_enabled".into(), prev.enabled.into());
                        ev.fields.insert("old_action".into(), prev.action.clone().into());
                        ev.fields.insert("old_remote_addresses".into(), json!(prev.remote_addresses));
                        out.push(ev);
                    } else {
                        out.push(rule_event(r, "added", if risky(r) { Severity::Medium } else { Severity::Low }));
                    }
                }
                for r in gone.iter().skip(added.len()) {
                    out.push(rule_event(r, "deleted", Severity::Low));
                }
            }
        }
    }
    out
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    interval_secs: u64,
    /// Leave rule changes to the Firewall event channel (2004/2005/2006,
    /// 2097/2099) when it is readable.
    defer_to_eventlog: bool,
}

fn default_settings() -> serde_json::Value {
    json!({ "interval_secs": 60, "defer_to_eventlog": true })
}

const FW_CHANNEL: &str = "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall";

const DOCS: &str = r#"# windows.firewall

Polls Windows Defender Firewall through `INetFwPolicy2` every
`interval_secs`:

* per profile (domain / private / public): enabled, default inbound /
  outbound action, block-all-inbound. Disabling a profile emits
  `protection_disabled` (high); other changes emit `config_change` (high when
  the default inbound action becomes allow). This module is authoritative for
  these profile states.
* the rule set: `firewall_rule_change` with `fields.change` = added / deleted /
  modified (same shape as the event-log mapping). Enabled inbound allow rules
  without a remote address restriction are `medium`.

**Duplicates:** with `defer_to_eventlog = true` (default) live rule changes are
left to the `Windows Firewall With Advanced Security/Firewall` channel
(2004/2005/2006 or 2097/2099 via `windows.eventlog`, which also names the
modifying application and user) whenever that channel is readable; rule
changes found at start-up are always reported. The channel's 2003
(profile setting changed) is a generic `config_change` and can overlap with
this module's profile events. Reading works without elevation.
"#;

/// Firewall polling monitor.
#[derive(Debug, Default)]
pub struct FirewallCollector;

#[async_trait]
impl Collector for FirewallCollector {
    fn manifest(&self) -> ModuleManifest {
        util::manifest(util::ManifestSpec {
            id: ID,
            name: "Windows Firewall",
            description: "Windows Defender Firewall profile state and rule set with change detection (INetFwPolicy2).",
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
            capabilities: &["firewall.state", "firewall.rules"],
            permissions: &["INetFwPolicy2:read"],
            docs: DOCS,
        })
    }

    async fn probe(&self, env: &ProbeEnv) -> Vec<Capability> {
        let s: Settings = match util::parse_settings(&default_settings(), &env.settings) {
            Ok(s) => s,
            Err(e) => return vec![Capability::unavailable("firewall.state", e.to_string())],
        };
        match tokio::task::spawn_blocking(read_state).await {
            Ok(Ok(st)) => {
                let n: usize = st.rules.values().map(Vec::len).sum();
                vec![
                    Capability::supported("firewall.state", "INetFwPolicy2"),
                    Capability::limited(
                        "firewall.rules",
                        "polling",
                        format!(
                            "{n} rules readable; polling every {} s, rules added and removed between polls are missed (the Firewall event channel records them)",
                            s.interval_secs
                        ),
                    ),
                ]
            }
            Ok(Err(e)) => vec![Capability::unavailable("firewall.state", e)],
            Err(e) => vec![Capability::unavailable("firewall.state", e.to_string())],
        }
    }

    async fn run(&self, ctx: CollectorContext) -> Result<(), CollectorError> {
        let s: Settings = util::parse_settings(&default_settings(), &ctx.settings)?;
        let interval = Duration::from_secs(s.interval_secs.max(5));
        let mut prev: Option<FwState> = util::load_state(&ctx.state_dir, STATE_FILE);
        let mut startup = true;
        loop {
            let defer =
                s.defer_to_eventlog && tokio::task::spawn_blocking(|| crate::eventlog::channel_readable(FW_CHANNEL)).await.unwrap_or(false);
            match tokio::task::spawn_blocking(read_state).await.map_err(CollectorError::other)? {
                Ok(st) => {
                    if let Some(old) = &prev {
                        for ev in diff_events(old, &st, startup || !defer) {
                            let ev = if startup { ev.field("detected_at_startup", true) } else { ev };
                            ctx.sink.emit(ev).await?;
                        }
                    }
                    if prev.as_ref() != Some(&st)
                        && let Err(e) = util::save_state(&ctx.state_dir, STATE_FILE, &st)
                    {
                        ctx.health.error(format!("cannot persist baseline: {e}"));
                    }
                    prev = Some(st);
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

    fn rule(name: &str, action: &str, remote: Option<&str>) -> Rule {
        Rule {
            name: name.into(),
            direction: "inbound".into(),
            action: action.into(),
            enabled: true,
            application: Some(r"C:\Users\Public\x.exe".into()),
            service: None,
            protocol: 6,
            local_ports: Some("4444".into()),
            remote_ports: None,
            local_addresses: None,
            remote_addresses: remote.map(str::to_string),
            profiles: 7,
            grouping: None,
            edge_traversal: false,
        }
    }

    fn state() -> FwState {
        let mut st = FwState::default();
        st.profiles.insert(
            "public".into(),
            Profile { enabled: true, default_inbound: "block".into(), default_outbound: "allow".into(), block_all_inbound: false },
        );
        st.rules.insert("A".into(), vec![rule("A", "allow", Some("10.0.0.0/8"))]);
        st
    }

    #[test]
    fn profile_disable_and_rule_changes() {
        let old = state();
        let mut new = state();
        new.profiles.get_mut("public").unwrap().enabled = false;
        new.rules.insert("Backdoor".into(), vec![rule("Backdoor", "allow", None)]);
        new.rules.get_mut("A").unwrap()[0].remote_addresses = None;
        let evs = diff_events(&old, &new, true);
        assert!(evs.iter().any(|e| e.action == "protection_disabled" && e.severity == Severity::High));
        let added = evs.iter().find(|e| e.fields.get("change") == Some(&json!("added"))).unwrap();
        assert_eq!(added.severity, Severity::Medium);
        assert_eq!(added.process.as_ref().unwrap().name.as_deref(), Some("x.exe"));
        let m = evs.iter().find(|e| e.fields.get("change") == Some(&json!("modified"))).unwrap();
        assert_eq!(m.fields["old_remote_addresses"], "10.0.0.0/8");
        let deferred = diff_events(&old, &new, false);
        assert_eq!(deferred.len(), 1, "only the profile event when rules are deferred");
    }

    #[test]
    fn live_read() {
        let st = read_state().unwrap();
        assert_eq!(st.profiles.len(), 3);
        assert!(st.rules.len() > 10);
    }
}
