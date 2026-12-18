//! The AI policy (`GET/PUT /ai/policy`), stored in the settings registry
//! under `ai.*` keys so it also shows up in `/settings`.
//!
//! API ↔ setting mapping: a `null` severity threshold is stored as `"never"`,
//! `daily_token_budget: null` (unlimited) is stored as `0`.

use ilios_ai::{DataPolicy, PolicySet};
use ilios_core::Severity;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::settings::{SettingDef, SettingKind, Settings, SettingsError};

/// Severity choices of the threshold settings (`never` = API `null`).
pub const THRESHOLDS: &[&str] = &["never", "info", "low", "medium", "high", "critical"];

pub const K_ENABLED: &str = "ai.enabled";
pub const K_LOCAL_ONLY: &str = "ai.local_only";
pub const K_AUTO_MIN: &str = "ai.auto_analyze_min_severity";
pub const K_VERIFY_MIN: &str = "ai.verify_min_severity";
pub const K_VERIFY_DIFFERENT: &str = "ai.verify_with_different_model";
pub const K_MAX_EVENTS: &str = "ai.max_events_per_prompt";
pub const K_BUDGET: &str = "ai.daily_token_budget";

/// Data-policy flags in API order.
pub const FLAGS: [&str; 6] = ["allow_cmdline", "allow_usernames", "allow_ips", "allow_hostnames", "allow_file_paths", "allow_raw"];

/// Upper bound of `ai.daily_token_budget`.
pub const MAX_BUDGET: i64 = 1_000_000_000_000;

fn flag_key(class: &str, flag: &str) -> &'static str {
    // a closed set of keys; leaking a handful of short strings once is fine,
    // but a static table avoids it entirely
    const TABLE: [[&str; 6]; 2] = [
        [
            "ai.external.allow_cmdline",
            "ai.external.allow_usernames",
            "ai.external.allow_ips",
            "ai.external.allow_hostnames",
            "ai.external.allow_file_paths",
            "ai.external.allow_raw",
        ],
        [
            "ai.local.allow_cmdline",
            "ai.local.allow_usernames",
            "ai.local.allow_ips",
            "ai.local.allow_hostnames",
            "ai.local.allow_file_paths",
            "ai.local.allow_raw",
        ],
    ];
    let row = if class == "external" { 0 } else { 1 };
    let col = FLAGS.iter().position(|f| *f == flag).unwrap_or(0);
    TABLE[row][col]
}

/// Setting definitions registered by the AI service at start.
pub fn setting_defs() -> Vec<SettingDef> {
    let mut v = vec![
        SettingDef {
            key: K_ENABLED,
            description: "AI analysis master switch (automatic and on-demand analyses, AI report narratives).",
            kind: SettingKind::Bool,
            default: json!(false),
        },
        SettingDef {
            key: K_LOCAL_ONLY,
            description: "Local-only AI: providers not marked is_local are never contacted.",
            kind: SettingKind::Bool,
            default: json!(false),
        },
        SettingDef {
            key: K_AUTO_MIN,
            description: "Minimum incident severity for automatic analysis (on creation and escalation); never = off.",
            kind: SettingKind::Enum(THRESHOLDS),
            default: json!("high"),
        },
        SettingDef {
            key: K_VERIFY_MIN,
            description: "Minimum incident severity for which an analysis is verified by a second model; never = off.",
            kind: SettingKind::Enum(THRESHOLDS),
            default: json!("high"),
        },
        SettingDef {
            key: K_VERIFY_DIFFERENT,
            description: "Verify with a model different from the one that produced the analysis (when one is routed).",
            kind: SettingKind::Bool,
            default: json!(true),
        },
        SettingDef {
            key: K_MAX_EVENTS,
            description: "Maximum number of events included in one AI prompt.",
            kind: SettingKind::Int { min: 1, max: 500 },
            default: json!(50),
        },
        SettingDef {
            key: K_BUDGET,
            description: "Daily LLM token budget (prompt + completion, UTC day); 0 = unlimited.",
            kind: SettingKind::Int { min: 0, max: MAX_BUDGET },
            default: json!(0),
        },
    ];
    let defaults = PolicySet::default();
    for (class, pol) in [("external", defaults.external), ("local", defaults.local)] {
        for flag in FLAGS {
            v.push(SettingDef {
                key: flag_key(class, flag),
                description: if class == "external" {
                    "Data policy for external (non-local) LLM providers: whether this kind of data may leave the server (otherwise it is pseudonymized or withheld)."
                } else {
                    "Data policy for local LLM providers: whether this kind of data may be sent (otherwise it is pseudonymized or withheld)."
                },
                kind: SettingKind::Bool,
                default: json!(get_flag(&pol, flag)),
            });
        }
    }
    v
}

fn get_flag(p: &DataPolicy, flag: &str) -> bool {
    match flag {
        "allow_cmdline" => p.allow_cmdline,
        "allow_usernames" => p.allow_usernames,
        "allow_ips" => p.allow_ips,
        "allow_hostnames" => p.allow_hostnames,
        "allow_file_paths" => p.allow_file_paths,
        _ => p.allow_raw,
    }
}

fn set_flag(p: &mut DataPolicy, flag: &str, v: bool) {
    match flag {
        "allow_cmdline" => p.allow_cmdline = v,
        "allow_usernames" => p.allow_usernames = v,
        "allow_ips" => p.allow_ips = v,
        "allow_hostnames" => p.allow_hostnames = v,
        "allow_file_paths" => p.allow_file_paths = v,
        _ => p.allow_raw = v,
    }
}

/// The effective AI policy.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AiPolicy {
    pub enabled: bool,
    pub local_only: bool,
    /// `None` = never.
    pub auto_analyze_min_severity: Option<Severity>,
    /// `None` = never.
    pub verify_min_severity: Option<Severity>,
    pub verify_with_different_model: bool,
    pub max_events_per_prompt: u32,
    /// `None` = unlimited.
    pub daily_token_budget: Option<u64>,
    pub external: DataPolicy,
    pub local: DataPolicy,
}

fn threshold(v: &Value) -> Option<Severity> {
    v.as_str().filter(|s| *s != "never").and_then(|s| s.parse().ok())
}

impl AiPolicy {
    /// Current policy from the settings registry.
    pub fn load(s: &Settings) -> AiPolicy {
        let mut external = DataPolicy::strict();
        let mut local = DataPolicy::strict();
        for flag in FLAGS {
            set_flag(&mut external, flag, s.get_bool(flag_key("external", flag)));
            set_flag(&mut local, flag, s.get_bool(flag_key("local", flag)));
        }
        let budget = s.get_i64(K_BUDGET);
        AiPolicy {
            enabled: s.get_bool(K_ENABLED),
            local_only: s.get_bool(K_LOCAL_ONLY),
            auto_analyze_min_severity: threshold(&s.get(K_AUTO_MIN)),
            verify_min_severity: threshold(&s.get(K_VERIFY_MIN)),
            verify_with_different_model: s.get_bool(K_VERIFY_DIFFERENT),
            max_events_per_prompt: s.get_i64(K_MAX_EVENTS).clamp(1, 500) as u32,
            daily_token_budget: (budget > 0).then_some(budget as u64),
            external,
            local,
        }
    }

    pub fn policies(&self) -> PolicySet {
        PolicySet { local: self.local, external: self.external }
    }

    /// Whether automatic analysis applies to an incident of `sev`.
    pub fn auto_applies(&self, sev: Severity) -> bool {
        self.enabled && self.auto_analyze_min_severity.is_some_and(|m| sev >= m)
    }

    /// Whether verification applies to an incident of `sev`.
    pub fn verify_applies(&self, sev: Severity) -> bool {
        self.verify_min_severity.is_some_and(|m| sev >= m)
    }

    /// Egress-relevant fields that differ from `new`: `local_only` and every
    /// data-policy flag (`external.*`, `local.*`). Changing any of them needs
    /// the admin-only `ai:egress`.
    pub fn egress_changes(&self, new: &AiPolicy) -> Vec<String> {
        let mut v = Vec::new();
        if self.local_only != new.local_only {
            v.push("local_only".to_string());
        }
        for (class, a, b) in [("external", &self.external, &new.external), ("local", &self.local, &new.local)] {
            for flag in FLAGS {
                if get_flag(a, flag) != get_flag(b, flag) {
                    v.push(format!("{class}.{flag}"));
                }
            }
        }
        v
    }

    /// The settings `(key, value)` pairs representing this policy.
    fn to_settings(&self) -> Vec<(&'static str, Value)> {
        let th = |s: Option<Severity>| json!(s.map(|s| s.as_str()).unwrap_or("never"));
        let mut v = vec![
            (K_ENABLED, json!(self.enabled)),
            (K_LOCAL_ONLY, json!(self.local_only)),
            (K_AUTO_MIN, th(self.auto_analyze_min_severity)),
            (K_VERIFY_MIN, th(self.verify_min_severity)),
            (K_VERIFY_DIFFERENT, json!(self.verify_with_different_model)),
            (K_MAX_EVENTS, json!(self.max_events_per_prompt)),
            (K_BUDGET, json!(self.daily_token_budget.unwrap_or(0))),
        ];
        for flag in FLAGS {
            v.push((flag_key("external", flag), json!(get_flag(&self.external, flag))));
            v.push((flag_key("local", flag), json!(get_flag(&self.local, flag))));
        }
        v
    }

    /// Persist every key (inside the caller's transaction). The in-memory
    /// settings cache is updated by [`Settings::set`]; on rollback the caller
    /// must reload the settings.
    pub async fn store(&self, s: &Settings, conn: &mut sqlx::PgConnection, user: Option<Uuid>) -> Result<(), SettingsError> {
        for (k, v) in self.to_settings() {
            s.set(conn, k, &v, user).await?;
        }
        Ok(())
    }
}

/// Partial data policy in a PUT body (omitted flags keep their value).
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DataPolicyPatch {
    pub allow_cmdline: Option<bool>,
    pub allow_usernames: Option<bool>,
    pub allow_ips: Option<bool>,
    pub allow_hostnames: Option<bool>,
    pub allow_file_paths: Option<bool>,
    pub allow_raw: Option<bool>,
}

impl DataPolicyPatch {
    pub fn apply(&self, p: &mut DataPolicy) {
        let pairs = [
            ("allow_cmdline", self.allow_cmdline),
            ("allow_usernames", self.allow_usernames),
            ("allow_ips", self.allow_ips),
            ("allow_hostnames", self.allow_hostnames),
            ("allow_file_paths", self.allow_file_paths),
            ("allow_raw", self.allow_raw),
        ];
        for (f, v) in pairs {
            if let Some(v) = v {
                set_flag(p, f, v);
            }
        }
    }
}

/// Deserialize helper distinguishing "absent" from `null`.
pub fn double_option<'de, D, T>(d: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(d).map(Some)
}

/// `PUT /ai/policy` body; omitted fields keep their value.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyPatch {
    pub enabled: Option<bool>,
    pub local_only: Option<bool>,
    #[serde(default, deserialize_with = "double_option")]
    pub auto_analyze_min_severity: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    pub verify_min_severity: Option<Option<String>>,
    pub verify_with_different_model: Option<bool>,
    pub max_events_per_prompt: Option<i64>,
    #[serde(default, deserialize_with = "double_option")]
    pub daily_token_budget: Option<Option<i64>>,
    pub external: Option<DataPolicyPatch>,
    pub local: Option<DataPolicyPatch>,
}

impl PolicyPatch {
    /// Apply onto `p`; `Err((field, message))` on invalid values.
    pub fn apply(&self, p: &mut AiPolicy) -> Result<(), (&'static str, String)> {
        fn sev(field: &'static str, v: &Option<String>) -> Result<Option<Severity>, (&'static str, String)> {
            match v.as_deref() {
                None | Some("never") => Ok(None),
                Some(s) => s
                    .parse::<Severity>()
                    .map(Some)
                    .map_err(|_| (field, format!("invalid severity {s:?} (info, low, medium, high, critical or null)"))),
            }
        }
        if let Some(v) = self.enabled {
            p.enabled = v;
        }
        if let Some(v) = self.local_only {
            p.local_only = v;
        }
        if let Some(v) = &self.auto_analyze_min_severity {
            p.auto_analyze_min_severity = sev("auto_analyze_min_severity", v)?;
        }
        if let Some(v) = &self.verify_min_severity {
            p.verify_min_severity = sev("verify_min_severity", v)?;
        }
        if let Some(v) = self.verify_with_different_model {
            p.verify_with_different_model = v;
        }
        if let Some(n) = self.max_events_per_prompt {
            if !(1..=500).contains(&n) {
                return Err(("max_events_per_prompt", "must be between 1 and 500".into()));
            }
            p.max_events_per_prompt = n as u32;
        }
        if let Some(b) = self.daily_token_budget {
            p.daily_token_budget = match b {
                None => None,
                Some(n) if (1..=MAX_BUDGET).contains(&n) => Some(n as u64),
                Some(_) => {
                    return Err(("daily_token_budget", format!("must be null (unlimited) or 1..={MAX_BUDGET}")));
                }
            };
        }
        if let Some(e) = &self.external {
            e.apply(&mut p.external);
        }
        if let Some(l) = &self.local {
            l.apply(&mut p.local);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_patch() {
        let s = Settings::new(setting_defs());
        let p = AiPolicy::load(&s);
        assert!(!p.enabled && !p.local_only);
        assert_eq!(p.auto_analyze_min_severity, Some(Severity::High));
        assert_eq!(p.daily_token_budget, None);
        assert_eq!(p.external, DataPolicy::strict());
        assert!(p.local.allow_usernames && !p.local.allow_raw);
        let mut q = p.clone();
        let patch: PolicyPatch = serde_json::from_value(json!({
            "enabled": true, "auto_analyze_min_severity": null, "daily_token_budget": 1000,
            "external": {"allow_ips": true}
        }))
        .unwrap();
        patch.apply(&mut q).unwrap();
        assert!(q.enabled);
        assert_eq!(q.auto_analyze_min_severity, None);
        assert_eq!(q.daily_token_budget, Some(1000));
        assert!(q.external.allow_ips && !q.external.allow_cmdline);
        assert_eq!(q.verify_min_severity, Some(Severity::High), "omitted keeps");
        let bad: PolicyPatch = serde_json::from_value(json!({"daily_token_budget": 0})).unwrap();
        assert!(bad.apply(&mut q.clone()).is_err());
        let bad: PolicyPatch = serde_json::from_value(json!({"verify_min_severity": "extreme"})).unwrap();
        assert!(bad.apply(&mut q.clone()).is_err());
        // egress-relevant changes are listed (data policy, local-only), others are not
        assert_eq!(p.egress_changes(&q), vec!["external.allow_ips".to_string()]);
        let mut r = q.clone();
        r.local_only = true;
        r.local.allow_raw = true;
        r.daily_token_budget = None;
        assert_eq!(q.egress_changes(&r), vec!["local_only".to_string(), "local.allow_raw".into()]);
        // all keys are registered and round-trip
        let keys: Vec<_> = q.to_settings().into_iter().map(|(k, _)| k).collect();
        let defs: Vec<_> = setting_defs().into_iter().map(|d| d.key).collect();
        for k in keys {
            assert!(defs.contains(&k), "{k}");
        }
    }

    #[test]
    fn thresholds() {
        let s = Settings::new(setting_defs());
        let mut p = AiPolicy::load(&s);
        assert!(!p.auto_applies(Severity::Critical), "disabled");
        p.enabled = true;
        assert!(p.auto_applies(Severity::High) && !p.auto_applies(Severity::Medium));
        p.auto_analyze_min_severity = None;
        assert!(!p.auto_applies(Severity::Critical));
        assert!(p.verify_applies(Severity::Critical));
    }
}
