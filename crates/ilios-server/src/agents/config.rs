//! Effective agent runtime configuration: `agent_policies` and
//! `module_configs` layered `global → system → agent` (most specific wins).
//!
//! * a collection profile ([`super::profiles`]) lies below all of these;
//! * policies: partial `AgentRuntimeConfig` objects, deep-merged in order
//!   onto the defaults;
//! * modules: per module, `enabled` comes from the most specific scope that
//!   configures it, `settings` are deep-merged in scope order;
//! * `version` = `agents.config_version`, bumped by [`bump_for_scope`]
//!   whenever an override changes.

use std::collections::BTreeMap;

use ilios_core::{AgentRuntimeConfig, ModuleSettings};
use serde::Serialize;
use serde_json::{Map, Value};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use super::profiles::{self, Applied};

/// Scope of an override row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    Global,
    System,
    Agent,
}

impl Scope {
    pub fn parse(s: &str) -> Option<Scope> {
        match s {
            "global" => Some(Scope::Global),
            "system" => Some(Scope::System),
            "agent" => Some(Scope::Agent),
            _ => None,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Scope::Global => "global",
            Scope::System => "system",
            Scope::Agent => "agent",
        }
    }
}

/// Recursively merge `overlay` into `base` (objects merge, everything else replaces).
pub fn merge_json(base: &mut Value, overlay: &Value) {
    match (base, overlay) {
        (Value::Object(b), Value::Object(o)) => {
            for (k, v) in o {
                match b.get_mut(k) {
                    Some(bv) if bv.is_object() && v.is_object() => merge_json(bv, v),
                    _ => {
                        b.insert(k.clone(), v.clone());
                    }
                }
            }
        }
        (b, o) => *b = o.clone(),
    }
}

/// Effective configuration plus where each module's configuration came from.
#[derive(Debug, Clone, Serialize)]
pub struct Effective {
    pub config: AgentRuntimeConfig,
    /// module id → most specific scope that configured it.
    pub module_sources: BTreeMap<String, Scope>,
    /// policy scopes that contributed, in order.
    pub policy_sources: Vec<Scope>,
    /// The collection profile below the individual settings. A module that is
    /// configured but not in `module_sources` comes from it alone.
    pub profile: Option<Applied>,
}

/// Keys a policy may set (everything but `version` and `modules`).
pub const POLICY_KEYS: [&str; 5] = ["heartbeat_interval_secs", "batch_max_events", "batch_max_delay_ms", "buffer_max_mb", "privacy"];

/// Compute the effective configuration for an agent. `None` if it does not exist.
pub async fn effective(conn: &mut PgConnection, agent_id: Uuid) -> Result<Option<Effective>, sqlx::Error> {
    let Some(row) = sqlx::query("SELECT system_id, config_version FROM agents WHERE id = $1 AND kind = 'agent'")
        .bind(agent_id)
        .fetch_optional(&mut *conn)
        .await?
    else {
        return Ok(None);
    };
    let system_id: Uuid = row.try_get("system_id")?;
    let version: i64 = row.try_get("config_version")?;

    let policies = sqlx::query(
        "SELECT scope_type, policy FROM agent_policies
         WHERE scope_type = 'global' OR (scope_type = 'system' AND scope_id = $1) OR (scope_type = 'agent' AND scope_id = $2)",
    )
    .bind(system_id)
    .bind(agent_id)
    .fetch_all(&mut *conn)
    .await?;
    let mut pol: Vec<(Scope, Value)> = Vec::new();
    for r in policies {
        if let Some(s) = Scope::parse(&r.try_get::<String, _>("scope_type")?) {
            pol.push((s, r.try_get("policy")?));
        }
    }
    let modules = sqlx::query(
        "SELECT scope_type, module_id, enabled, settings FROM module_configs
         WHERE scope_type = 'global' OR (scope_type = 'system' AND scope_id = $1) OR (scope_type = 'agent' AND scope_id = $2)",
    )
    .bind(system_id)
    .bind(agent_id)
    .fetch_all(&mut *conn)
    .await?;
    let mut mods: Vec<(Scope, String, bool, Value)> = Vec::new();
    for r in modules {
        if let Some(s) = Scope::parse(&r.try_get::<String, _>("scope_type")?) {
            mods.push((s, r.try_get("module_id")?, r.try_get("enabled")?, r.try_get("settings")?));
        }
    }
    let profile = profiles::applied(conn, system_id, agent_id).await?;
    Ok(Some(layer(version, profile.as_ref(), pol, mods)))
}

/// Pure layering (unit-tested).
pub fn layer(
    version: i64,
    profile: Option<&Applied>,
    mut policies: Vec<(Scope, Value)>,
    mut modules: Vec<(Scope, String, bool, Value)>,
) -> Effective {
    policies.sort_by_key(|(s, _)| *s);
    modules.sort_by_key(|a| a.0);
    let mut base = serde_json::to_value(AgentRuntimeConfig::default()).unwrap_or(Value::Object(Map::new()));
    if let Some(p) = profile {
        merge_json(&mut base, &Value::Object(p.contents.policy.clone()));
    }
    let mut policy_sources = Vec::new();
    for (scope, p) in &policies {
        if let Value::Object(o) = p {
            let filtered: Map<String, Value> =
                o.iter().filter(|(k, _)| POLICY_KEYS.contains(&k.as_str())).map(|(k, v)| (k.clone(), v.clone())).collect();
            merge_json(&mut base, &Value::Object(filtered));
            policy_sources.push(*scope);
        }
    }
    let mut config: AgentRuntimeConfig = serde_json::from_value(base).unwrap_or_default();
    config.version = version;
    let mut module_sources = BTreeMap::new();
    let mut merged: BTreeMap<String, (bool, Value)> = BTreeMap::new();
    for (id, m) in profile.into_iter().flat_map(|p| &p.contents.modules) {
        merged.insert(id.clone(), (m.enabled, m.settings.clone()));
    }
    for (scope, id, enabled, settings) in modules {
        let entry = merged.entry(id.clone()).or_insert((enabled, Value::Object(Map::new())));
        entry.0 = enabled;
        if settings.is_object() {
            merge_json(&mut entry.1, &settings);
        }
        module_sources.insert(id, scope);
    }
    config.modules = merged.into_iter().map(|(id, (enabled, settings))| (id, ModuleSettings { enabled, settings })).collect();
    Effective { config, module_sources, policy_sources, profile: profile.cloned() }
}

/// Validate a policy object (allowed keys, types and ranges).
pub fn validate_policy(policy: &Value) -> Result<(), String> {
    let Value::Object(o) = policy else { return Err("policy must be a JSON object".into()) };
    for k in o.keys() {
        if !POLICY_KEYS.contains(&k.as_str()) {
            return Err(format!("unknown policy key {k:?} (allowed: {})", POLICY_KEYS.join(", ")));
        }
    }
    let mut base = serde_json::to_value(AgentRuntimeConfig::default()).map_err(|e| e.to_string())?;
    merge_json(&mut base, policy);
    let c: AgentRuntimeConfig = serde_json::from_value(base).map_err(|e| format!("invalid policy: {e}"))?;
    let range = |name: &str, v: u32, lo: u32, hi: u32| {
        if v < lo || v > hi { Err(format!("{name} must be between {lo} and {hi}")) } else { Ok(()) }
    };
    range("heartbeat_interval_secs", c.heartbeat_interval_secs, 5, 3600)?;
    range("batch_max_events", c.batch_max_events, 1, 10_000)?;
    range("batch_max_delay_ms", c.batch_max_delay_ms, 100, 600_000)?;
    range("buffer_max_mb", c.buffer_max_mb, 16, 65_536)?;
    if c.privacy.max_field_len < 64 || c.privacy.max_field_len > 1_048_576 {
        return Err("privacy.max_field_len must be between 64 and 1048576".into());
    }
    if c.privacy.redact_patterns.len() > 100 {
        return Err("privacy.redact_patterns: at most 100 patterns".into());
    }
    for p in &c.privacy.redact_patterns {
        regex::RegexBuilder::new(p)
            .size_limit(1 << 20)
            .build()
            .map_err(|e| format!("privacy.redact_patterns: invalid regular expression {p:?}: {e}"))?;
    }
    Ok(())
}

/// Shown instead of a secret in module settings.
pub const MASKED: &str = "***";

/// Copy of module `settings` for readers who may not edit them, and for the
/// audit log: header values, secret-named strings and credentials in URLs are
/// replaced by [`MASKED`].
pub fn mask_secrets(settings: &Value) -> Value {
    const WORDS: &[&str] =
        &["password", "passwd", "pwd", "secret", "token", "apikey", "privatekey", "credential", "authorization", "cookie"];
    const PLAIN_HEADERS: &[&str] = &["accept", "accept-language", "content-type", "host", "user-agent"];
    let secret_name = |k: &str| {
        let k: String = k.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_lowercase();
        WORDS.iter().any(|w| k.contains(w))
    };
    let url = |s: &str| {
        let Some((scheme, rest)) = s.split_once("://") else { return s.to_string() };
        let (authority, tail) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
        let authority = match authority.rsplit_once('@') {
            Some((_, host)) => format!("{MASKED}@{host}"),
            None => authority.to_string(),
        };
        let tail = match tail.split_once('?') {
            Some((path, query)) => {
                let q: Vec<String> = query
                    .split('&')
                    .map(|kv| match kv.split_once('=') {
                        Some((k, _)) if secret_name(k) || k.eq_ignore_ascii_case("key") || k.eq_ignore_ascii_case("sig") => {
                            format!("{k}={MASKED}")
                        }
                        _ => kv.to_string(),
                    })
                    .collect();
                format!("{path}?{}", q.join("&"))
            }
            None => tail.to_string(),
        };
        format!("{scheme}://{authority}{tail}")
    };
    match settings {
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, v)| {
                    let v = match v {
                        Value::Object(h) if k.eq_ignore_ascii_case("headers") => Value::Object(
                            h.iter()
                                .map(|(n, v)| {
                                    let plain = PLAIN_HEADERS.contains(&n.to_ascii_lowercase().as_str());
                                    (n.clone(), if plain { v.clone() } else { Value::String(MASKED.into()) })
                                })
                                .collect(),
                        ),
                        Value::String(s) if !s.is_empty() && secret_name(k) => Value::String(MASKED.into()),
                        v => mask_secrets(v),
                    };
                    (k.clone(), v)
                })
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.iter().map(mask_secrets).collect()),
        Value::String(s) => Value::String(url(s)),
        v => v.clone(),
    }
}

/// Bump `config_version` of exactly the agents a scope affects. Returns the
/// number of agents bumped.
pub async fn bump_for_scope(conn: &mut PgConnection, scope: Scope, scope_id: Option<Uuid>) -> Result<u64, sqlx::Error> {
    let q = match scope {
        Scope::Global => sqlx::query("UPDATE agents SET config_version = config_version + 1, updated_at = now() WHERE status <> 'revoked' AND kind = 'agent'"),
        Scope::System => sqlx::query(
            "UPDATE agents SET config_version = config_version + 1, updated_at = now() WHERE system_id = $1 AND status <> 'revoked' AND kind = 'agent'",
        )
        .bind(scope_id),
        Scope::Agent => {
            sqlx::query("UPDATE agents SET config_version = config_version + 1, updated_at = now() WHERE id = $1").bind(scope_id)
        }
    };
    Ok(q.execute(conn).await?.rows_affected())
}

/// Validate module `settings` against a JSON Schema reported by agents.
/// Remote `$ref`s are never loaded.
pub fn validate_against_schema(schema: &Value, instance: &Value) -> Result<(), String> {
    struct NoLoader;
    impl boon::UrlLoader for NoLoader {
        fn load(&self, url: &str) -> Result<Value, Box<dyn std::error::Error>> {
            Err(format!("loading external schema {url} is not allowed").into())
        }
    }
    let mut schemas = boon::Schemas::new();
    let mut c = boon::Compiler::new();
    c.use_loader(Box::new(NoLoader));
    c.add_resource("urn:ilios:module-config-schema", schema.clone()).map_err(|e| format!("module config_schema is invalid: {e}"))?;
    let idx = c.compile("urn:ilios:module-config-schema", &mut schemas).map_err(|e| format!("module config_schema is invalid: {e}"))?;
    schemas.validate(instance, idx).map_err(|e| format!("{e:#}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_in_settings_are_masked() {
        let s = json!({"checks": [{"name": "api", "url": "https://u:p@h/x?token=abc&page=2", "body_regex": "ok",
            "headers": {"Authorization": "Bearer x", "X-Custom": "y", "Accept": "text/html"}, "password": "z", "timeout_ms": 5}]});
        assert_eq!(
            mask_secrets(&s),
            json!({"checks": [{"name": "api", "url": "https://***@h/x?token=***&page=2", "body_regex": "ok",
                "headers": {"Authorization": "***", "X-Custom": "***", "Accept": "text/html"}, "password": "***", "timeout_ms": 5}]})
        );
    }
    use serde_json::json;

    #[test]
    fn layering_most_specific_wins() {
        let e = layer(
            7,
            None,
            vec![
                (Scope::Agent, json!({"heartbeat_interval_secs": 10})),
                (Scope::Global, json!({"heartbeat_interval_secs": 60, "buffer_max_mb": 100, "version": 99})),
            ],
            vec![
                (Scope::System, "linux.journald".into(), false, json!({"units": ["ssh"], "x": {"b": 2}})),
                (Scope::Global, "linux.journald".into(), true, json!({"units": ["all"], "x": {"a": 1}, "keep": 1})),
                (Scope::Global, "agent.metrics".into(), true, json!({})),
            ],
        );
        assert_eq!(e.config.version, 7);
        assert_eq!(e.config.heartbeat_interval_secs, 10);
        assert_eq!(e.config.buffer_max_mb, 100);
        let j = &e.config.modules["linux.journald"];
        assert!(!j.enabled);
        assert_eq!(j.settings, json!({"units": ["ssh"], "x": {"a": 1, "b": 2}, "keep": 1}));
        assert_eq!(e.module_sources["linux.journald"], Scope::System);
        assert_eq!(e.module_sources["agent.metrics"], Scope::Global);
        assert_eq!(e.policy_sources, vec![Scope::Global, Scope::Agent]);
    }

    #[test]
    fn policy_validation() {
        assert!(validate_policy(&json!({"heartbeat_interval_secs": 15})).is_ok());
        assert!(validate_policy(&json!({"heartbeat_interval_secs": 1})).is_err());
        assert!(validate_policy(&json!({"modules": {}})).is_err());
        assert!(validate_policy(&json!({"privacy": {"redact_patterns": ["(unclosed"]}})).is_err());
        assert!(validate_policy(&json!({"privacy": {"collect_raw": true}})).is_ok());
        assert!(validate_policy(&json!([1])).is_err());
    }

    #[test]
    fn schema_validation() {
        let schema =
            json!({"type": "object", "properties": {"interval": {"type": "integer", "minimum": 5}}, "additionalProperties": false});
        assert!(validate_against_schema(&schema, &json!({"interval": 10})).is_ok());
        assert!(validate_against_schema(&schema, &json!({"interval": 1})).is_err());
        assert!(validate_against_schema(&schema, &json!({"other": 1})).is_err());
        let remote = json!({"$ref": "file:///etc/passwd"});
        assert!(validate_against_schema(&remote, &json!({})).is_err());
    }
}
