//! Collection profiles: named presets of what a computer reports.
//!
//! A profile is a layer below every individual setting: module configurations
//! and agent policies win over it, whatever their scope. Of several profiles
//! that cover an agent only the most specific one counts, as a whole. Without
//! one ("custom") nothing changes compared to the defaults of the agent.
//!
//! The contents live here. Whoever changes a profile raises its `version`:
//! an applied profile stays as it was until it is applied again.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use ilios_core::{ModuleReport, ModuleSettings};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use super::config::{Effective, Scope, layer};

/// Name of the state without a profile.
pub const CUSTOM: &str = "custom";

/// What a profile sets.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Contents {
    /// Agent policy keys.
    #[serde(default)]
    pub policy: Map<String, Value>,
    /// Module id → switch and settings.
    #[serde(default)]
    pub modules: BTreeMap<String, ModuleSettings>,
}

/// A built-in profile.
#[derive(Debug, Clone, Serialize)]
pub struct Profile {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub version: i32,
    #[serde(flatten)]
    pub contents: Contents,
}

fn object(v: Value) -> Map<String, Value> {
    match v {
        Value::Object(o) => o,
        _ => Map::new(),
    }
}

fn contents(policy: Value, modules: &[(&str, bool, Value)]) -> Contents {
    Contents {
        policy: object(policy),
        modules: modules
            .iter()
            .map(|(id, enabled, s)| (id.to_string(), ModuleSettings { enabled: *enabled, settings: s.clone() }))
            .collect(),
    }
}

/// Every built-in profile.
pub fn all() -> Vec<Profile> {
    vec![
        Profile {
            id: "workstation",
            name: "Workstation",
            description: "Desktops and laptops: all security sources, less load and fewer events. Metrics every 5 minutes, \
                          connections looked at less often, no containers.",
            version: 1,
            contents: contents(
                json!({}),
                &[
                    ("agent.metrics", true, json!({ "interval_secs": 300 })),
                    ("linux.containers", false, json!({})),
                    ("linux.journald", true, json!({ "max_priority": 5 })),
                    ("linux.network", true, json!({ "interval_secs": 15 })),
                    ("windows.network", true, json!({ "interval_ms": 10_000 })),
                ],
            ),
        },
        Profile {
            id: "server",
            name: "Server",
            description: "Always-on machines: everything that is on by default, and also database logs and the search for secrets \
                          in readable files. Keeps more events while the ILIOS server cannot be reached.",
            version: 1,
            contents: contents(
                json!({ "buffer_max_mb": 1024 }),
                &[("agent.database", true, json!({ "auto_discover": true })), ("agent.secrets", true, json!({}))],
            ),
        },
        Profile {
            id: "minimal",
            name: "Minimal",
            description: "Small or slow machines: logins, accounts, services, scheduled tasks, firewall, protection software, installed \
                          software and basic metrics. Rules about processes, connections and file changes have nothing to work with.",
            version: 1,
            contents: contents(
                json!({}),
                &[
                    ("agent.config_drift", false, json!({})),
                    ("agent.fim", false, json!({})),
                    ("agent.metrics", true, json!({ "interval_secs": 300, "processes": false })),
                    ("linux.containers", false, json!({})),
                    ("linux.filesystem", false, json!({})),
                    ("linux.journald", true, json!({ "max_priority": 4 })),
                    ("linux.network", false, json!({})),
                    ("linux.process", false, json!({})),
                    ("windows.filesystem", false, json!({})),
                    ("windows.network", false, json!({})),
                    ("windows.process", false, json!({})),
                    ("windows.registry", false, json!({})),
                ],
            ),
        },
    ]
}

/// The built-in profile `id`.
pub fn find(id: &str) -> Option<Profile> {
    all().into_iter().find(|p| p.id == id)
}

/// A profile that is applied to a scope.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Applied {
    #[serde(rename = "scope_type")]
    pub scope: Scope,
    #[serde(rename = "id")]
    pub profile: String,
    pub version: i32,
    #[serde(skip)]
    pub contents: Contents,
}

/// The profile that counts for an agent.
pub async fn applied(conn: &mut PgConnection, system: Uuid, agent: Uuid) -> Result<Option<Applied>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT scope_type, profile, version, config FROM collection_profiles
         WHERE scope_type = 'global' OR system_id = $1 OR agent_id = $2
         ORDER BY array_position(ARRAY['agent', 'system', 'global'], scope_type) LIMIT 1",
    )
    .bind(system)
    .bind(agent)
    .fetch_optional(conn)
    .await?;
    row.map(|r| from_row(&r)).transpose()
}

fn from_row(r: &sqlx::postgres::PgRow) -> Result<Applied, sqlx::Error> {
    Ok(Applied {
        scope: Scope::parse(&r.try_get::<String, _>("scope_type")?).unwrap_or(Scope::Global),
        profile: r.try_get("profile")?,
        version: r.try_get("version")?,
        contents: serde_json::from_value(r.try_get("config")?).map_err(|e| sqlx::Error::Decode(e.into()))?,
    })
}

/// One setting that a profile changes, or would change if no individual
/// setting were in its way.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Change {
    /// `None` for an agent policy key.
    pub module_id: Option<String>,
    /// `enabled`, or the name of a setting or policy key.
    pub field: String,
    pub from: Value,
    pub to: Value,
    /// Operating systems of the agents.
    pub os: BTreeSet<String>,
    pub agents: usize,
}

/// A value of the profile that an individual setting overrides.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Kept {
    pub module_id: Option<String>,
    pub field: String,
    /// The individual value, which stays.
    pub value: Value,
    pub profile_value: Value,
    pub agents: usize,
}

/// What applying a profile to a scope changes.
#[derive(Debug, Default, Serialize)]
pub struct Diff {
    pub agents_affected: usize,
    pub agents_changed: usize,
    /// Agents below the scope that keep a more specific profile.
    pub agents_with_own_profile: usize,
    pub changes: Vec<Change>,
    pub kept: Vec<Kept>,
}

type Policies = Vec<(Scope, Value)>;
type Modules = Vec<(Scope, String, bool, Value)>;

/// Individual settings and profiles by scope and target.
struct Overrides {
    policies: Vec<(Scope, Option<Uuid>, Value)>,
    modules: Vec<(Scope, Option<Uuid>, String, bool, Value)>,
    profiles: HashMap<(Scope, Option<Uuid>), Applied>,
}

impl Overrides {
    async fn load(conn: &mut PgConnection) -> Result<Overrides, sqlx::Error> {
        let scope = |r: &sqlx::postgres::PgRow| -> Result<Scope, sqlx::Error> {
            Ok(Scope::parse(&r.try_get::<String, _>("scope_type")?).unwrap_or(Scope::Global))
        };
        let policies = sqlx::query("SELECT scope_type, scope_id, policy FROM agent_policies")
            .fetch_all(&mut *conn)
            .await?
            .iter()
            .map(|r| Ok((scope(r)?, r.try_get("scope_id")?, r.try_get("policy")?)))
            .collect::<Result<_, sqlx::Error>>()?;
        let modules = sqlx::query("SELECT scope_type, scope_id, module_id, enabled, settings FROM module_configs")
            .fetch_all(&mut *conn)
            .await?
            .iter()
            .map(|r| Ok((scope(r)?, r.try_get("scope_id")?, r.try_get("module_id")?, r.try_get("enabled")?, r.try_get("settings")?)))
            .collect::<Result<_, sqlx::Error>>()?;
        let profiles = sqlx::query("SELECT *, coalesce(system_id, agent_id) AS scope_id FROM collection_profiles")
            .fetch_all(&mut *conn)
            .await?
            .iter()
            .map(|r| Ok(((scope(r)?, r.try_get("scope_id")?), from_row(r)?)))
            .collect::<Result<_, sqlx::Error>>()?;
        Ok(Overrides { policies, modules, profiles })
    }

    fn individual(&self, system: Uuid, agent: Uuid) -> (Policies, Modules) {
        let covers = |s: Scope, id: Option<Uuid>| match s {
            Scope::Global => true,
            Scope::System => id == Some(system),
            Scope::Agent => id == Some(agent),
        };
        (
            self.policies.iter().filter(|p| covers(p.0, p.1)).map(|p| (p.0, p.2.clone())).collect(),
            self.modules.iter().filter(|m| covers(m.0, m.1)).map(|m| (m.0, m.2.clone(), m.3, m.4.clone())).collect(),
        )
    }

    /// The profile that counts for an agent, with the one of `scope` replaced.
    fn profile<'a>(&'a self, system: Uuid, agent: Uuid, scope: Scope, new: Option<&'a Applied>) -> Option<&'a Applied> {
        [(Scope::Agent, Some(agent)), (Scope::System, Some(system)), (Scope::Global, None)]
            .into_iter()
            .find_map(|k| if k.0 == scope { new } else { self.profiles.get(&k) })
    }
}

/// Value of one setting for an agent: configured, else its module's default.
fn value(e: &Effective, reports: &[ModuleReport], module: Option<&str>, field: &str) -> Value {
    let Some(id) = module else {
        return serde_json::to_value(&e.config).ok().and_then(|c| c.get(field).cloned()).unwrap_or(Value::Null);
    };
    let set = e.config.modules.get(id);
    let manifest = reports.iter().map(|r| &r.manifest).find(|m| m.id == id);
    if field == "enabled" {
        return json!(set.map_or_else(|| manifest.is_some_and(|m| m.enabled_by_default), |s| s.enabled));
    }
    set.and_then(|s| s.settings.get(field)).or_else(|| manifest.and_then(|m| m.default_settings.get(field))).cloned().unwrap_or(Value::Null)
}

/// The settings that a profile mentions, for the modules the agent has.
fn fields(p: Option<&Applied>, reports: &[ModuleReport]) -> Vec<(Option<String>, String, Value)> {
    let Some(c) = p.map(|p| &p.contents) else { return Vec::new() };
    let mut out: Vec<_> = c.policy.iter().map(|(k, v)| (None, k.clone(), v.clone())).collect();
    for (id, m) in c.modules.iter().filter(|(id, _)| reports.iter().any(|r| r.manifest.id == **id)) {
        out.push((Some(id.clone()), "enabled".into(), json!(m.enabled)));
        out.extend(m.settings.as_object().into_iter().flatten().map(|(k, v)| (Some(id.clone()), k.clone(), v.clone())));
    }
    out
}

/// Compare the configuration of every computer of a scope as it is now and
/// with `new` as the profile of that scope (`None` = custom).
pub async fn diff(conn: &mut PgConnection, scope: Scope, scope_id: Option<Uuid>, new: Option<&Applied>) -> Result<Diff, sqlx::Error> {
    let covered: Vec<super::Computer> = super::computers(&mut *conn)
        .await?
        .into_iter()
        .filter(|c| match scope {
            Scope::Global => true,
            Scope::System => scope_id == Some(c.system_id),
            Scope::Agent => scope_id == Some(c.id),
        })
        .collect();
    let ids: Vec<Uuid> = covered.iter().map(|c| c.id).collect();
    let mut reports: HashMap<Uuid, Vec<ModuleReport>> = HashMap::new();
    for r in sqlx::query("SELECT id, modules FROM agents WHERE id = ANY($1)").bind(&ids).fetch_all(&mut *conn).await? {
        reports.insert(r.try_get("id")?, serde_json::from_value(r.try_get("modules")?).unwrap_or_default());
    }
    let all = Overrides::load(conn).await?;
    let mut d = Diff { agents_affected: covered.len(), ..Diff::default() };
    for c in &covered {
        let modules = reports.remove(&c.id).unwrap_or_default();
        let before = all.profile(c.system_id, c.id, scope, all.profiles.get(&(scope, scope_id)));
        let after = all.profile(c.system_id, c.id, scope, new);
        if after.is_some_and(|p| p.scope > scope) {
            d.agents_with_own_profile += 1;
            continue;
        }
        let (policies, configs) = all.individual(c.system_id, c.id);
        let old = layer(0, before, policies.clone(), configs.clone());
        let now = layer(0, after, policies, configs);
        let wanted = fields(after, &modules);
        let mut names: BTreeSet<(Option<String>, String)> =
            fields(before, &modules).into_iter().chain(wanted.iter().cloned()).map(|(m, f, _)| (m, f)).collect();
        let mut changed = false;
        while let Some((module, field)) = names.pop_first() {
            let (from, to) = (value(&old, &modules, module.as_deref(), &field), value(&now, &modules, module.as_deref(), &field));
            if from != to {
                changed = true;
                match d.changes.iter_mut().find(|x| x.module_id == module && x.field == field && x.from == from && x.to == to) {
                    Some(x) => {
                        x.agents += 1;
                        x.os.insert(c.os.clone());
                    }
                    None => d.changes.push(Change {
                        module_id: module.clone(),
                        field: field.clone(),
                        from,
                        to: to.clone(),
                        os: BTreeSet::from([c.os.clone()]),
                        agents: 1,
                    }),
                }
            }
            if let Some((_, _, profile_value)) = wanted.iter().find(|w| w.0 == module && w.1 == field && w.2 != to) {
                match d.kept.iter_mut().find(|x| x.module_id == module && x.field == field && x.value == to) {
                    Some(x) => x.agents += 1,
                    None => d.kept.push(Kept { module_id: module, field, value: to, profile_value: profile_value.clone(), agents: 1 }),
                }
            }
        }
        d.agents_changed += usize::from(changed);
    }
    d.changes.sort_by(|a, b| (&a.module_id, &a.field).cmp(&(&b.module_id, &b.field)));
    d.kept.sort_by(|a, b| (&a.module_id, &a.field).cmp(&(&b.module_id, &b.field)));
    Ok(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn applied(id: &str) -> Applied {
        let p = find(id).unwrap();
        Applied { scope: Scope::Agent, profile: p.id.into(), version: p.version, contents: p.contents }
    }

    #[test]
    fn built_in_profiles_are_well_formed() {
        for p in all() {
            super::super::config::validate_policy(&Value::Object(p.contents.policy.clone())).unwrap();
            let stored: Contents = serde_json::from_value(serde_json::to_value(&p.contents).unwrap()).unwrap();
            assert_eq!(stored, p.contents);
            assert!(p.id != CUSTOM && p.contents.modules.values().all(|m| m.settings.is_object()));
        }
    }

    #[test]
    fn every_individual_setting_wins_over_a_profile() {
        let e = layer(
            1,
            Some(&applied("minimal")),
            vec![],
            vec![
                (Scope::Global, "linux.process".into(), true, json!({})),
                (Scope::Global, "agent.metrics".into(), true, json!({ "interval_secs": 30 })),
            ],
        );
        assert!(e.config.modules["linux.process"].enabled, "although the profile is more specific");
        assert_eq!(e.config.modules["agent.metrics"].settings, json!({ "interval_secs": 30, "processes": false }));
        assert!(!e.config.modules["linux.network"].enabled);
        assert_eq!(e.module_sources.get("linux.network"), None, "comes from the profile");
        let e = layer(1, Some(&applied("server")), vec![(Scope::Global, json!({ "buffer_max_mb": 100 }))], vec![]);
        assert_eq!(e.config.buffer_max_mb, 100);
    }
}
