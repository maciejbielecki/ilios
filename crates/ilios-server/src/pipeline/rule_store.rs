//! Rule store: built-in pack seeding, loading rules / threat indicators /
//! suppressions from the database into the engine (hot reload).

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use chrono::{DateTime, Utc};
use ilios_core::Severity;
use ilios_detect::{Indicator, IndicatorKind, Rule, RuleLoadError, Suppression, SuppressionSet, ThreatIntel};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool, Row};
use uuid::Uuid;

use super::runner::lock_engine;
use crate::state::AppState;

/// Advisory lock serializing pack seeding across server processes ("ILIOSRUL").
const SEED_LOCK_KEY: i64 = 0x494C_494F_5352_554C;

/// SHA-256 hex of a YAML source.
pub fn yaml_hash(src: &str) -> String {
    hex::encode(Sha256::digest(src.as_bytes()))
}

/// The YAML source of the built-in rule `id`, if it is part of the pack.
pub fn builtin_source(id: &str) -> Option<(&'static str, Rule)> {
    ilios_detect::builtin_rule_sources().iter().find_map(|(_, src)| match ilios_detect::validate(src) {
        Ok(r) if r.id == id => Some((*src, r)),
        _ => None,
    })
}

/// Column values derived from a rule.
pub struct RuleColumns {
    pub name: String,
    pub description: String,
    pub severity: i16,
    pub category: String,
    pub os: Option<&'static str>,
    pub mitre: Vec<String>,
    pub tags: Vec<String>,
    pub definition: Value,
}

impl RuleColumns {
    pub fn of(rule: &Rule) -> RuleColumns {
        RuleColumns {
            name: rule.name.clone(),
            description: rule.description.clone(),
            severity: rule.severity.as_i16(),
            category: rule.category.clone(),
            os: rule.os.map(|o| o.as_str()),
            mitre: rule.mitre.clone(),
            tags: rule.tags.clone(),
            definition: serde_json::to_value(rule).unwrap_or(Value::Null),
        }
    }
}

/// Insert new built-in rules and update unchanged (not overridden) ones whose
/// pack YAML changed. The administrator's `enabled` flag and overrides are
/// never touched.
pub async fn seed_builtin_rules(db: &PgPool) -> anyhow::Result<()> {
    let mut tx = db.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)").bind(SEED_LOCK_KEY).execute(&mut *tx).await?;
    let rows = sqlx::query("SELECT id, source, overridden, pack_hash FROM detection_rules").fetch_all(&mut *tx).await?;
    let mut existing: HashMap<String, (String, bool, Option<String>)> = HashMap::new();
    for r in rows {
        existing.insert(r.try_get("id")?, (r.try_get("source")?, r.try_get("overridden")?, r.try_get("pack_hash")?));
    }
    let (mut inserted, mut updated) = (0u32, 0u32);
    for (path, src) in ilios_detect::builtin_rule_sources() {
        let rule = match ilios_detect::validate(src) {
            Ok(r) => r,
            Err(d) => {
                tracing::error!(path, "built-in rule does not validate: {:?}", d);
                continue;
            }
        };
        let hash = yaml_hash(src);
        let c = RuleColumns::of(&rule);
        match existing.get(&rule.id) {
            None => {
                sqlx::query(
                    "INSERT INTO detection_rules (id, name, description, severity, category, enabled, source, os, mitre, tags,
                        definition, yaml, pack_hash)
                     VALUES ($1, $2, $3, $4, $5, $6, 'builtin', $7, $8, $9, $10, $11, $12) ON CONFLICT (id) DO NOTHING",
                )
                .bind(&rule.id)
                .bind(&c.name)
                .bind(&c.description)
                .bind(c.severity)
                .bind(&c.category)
                .bind(rule.enabled)
                .bind(c.os)
                .bind(&c.mitre)
                .bind(&c.tags)
                .bind(&c.definition)
                .bind(*src)
                .bind(&hash)
                .execute(&mut *tx)
                .await?;
                inserted += 1;
            }
            Some((source, overridden, old)) if source == "builtin" && !overridden && old.as_deref() != Some(hash.as_str()) => {
                sqlx::query(
                    "UPDATE detection_rules SET name = $2, description = $3, severity = $4, category = $5, os = $6, mitre = $7,
                        tags = $8, definition = $9, yaml = $10, pack_hash = $11, version = version + 1, updated_at = now()
                     WHERE id = $1",
                )
                .bind(&rule.id)
                .bind(&c.name)
                .bind(&c.description)
                .bind(c.severity)
                .bind(&c.category)
                .bind(c.os)
                .bind(&c.mitre)
                .bind(&c.tags)
                .bind(&c.definition)
                .bind(*src)
                .bind(&hash)
                .execute(&mut *tx)
                .await?;
                updated += 1;
            }
            Some((source, _, _)) if source != "builtin" => {
                tracing::warn!(rule_id = %rule.id, "a {source} rule uses the id of a built-in rule; the built-in is not loaded");
            }
            _ => {}
        }
    }
    tx.commit().await?;
    tracing::info!(inserted, updated, "built-in rule pack seeded");
    Ok(())
}

/// All rules from the database with the `enabled` column applied.
/// Rows whose stored definition no longer deserializes are reported.
pub async fn load_rules(conn: &mut PgConnection) -> Result<(Vec<Rule>, Vec<RuleLoadError>), sqlx::Error> {
    let rows = sqlx::query("SELECT id, definition, enabled FROM detection_rules ORDER BY id").fetch_all(conn).await?;
    let mut rules = Vec::with_capacity(rows.len());
    let mut errors = Vec::new();
    for r in rows {
        let id: String = r.try_get("id")?;
        let def: Value = r.try_get("definition")?;
        match serde_json::from_value::<Rule>(def) {
            Ok(mut rule) => {
                rule.enabled = r.try_get("enabled")?;
                rule.id = id;
                rules.push(rule);
            }
            Err(e) => errors.push(RuleLoadError {
                rule_id: id,
                diagnostics: vec![ilios_detect::Diagnostic::general(format!("stored definition is invalid: {e}"))],
            }),
        }
    }
    Ok((rules, errors))
}

/// Reload all rules into the engine (state of unchanged rules is kept).
pub async fn reload_rules(state: &AppState) -> anyhow::Result<()> {
    let Some(svc) = super::service(state) else { return Ok(()) };
    let _g = svc.reload_lock.lock().await;
    let mut conn = state.db.acquire().await?;
    let (mut rules, mut errors) = load_rules(&mut conn).await?;
    if !svc.switches.is_on("detect.rules") {
        // module disabled: no rules in the engine (state is dropped)
        rules.clear();
        errors.clear();
    }
    drop(conn);
    let engine = svc.engine.clone();
    let load_errors = tokio::task::spawn_blocking(move || lock_engine(&engine).set_rules(rules)).await?;
    errors.extend(load_errors);
    for e in &errors {
        tracing::warn!(rule_id = %e.rule_id, "rule not loaded: {:?}", e.diagnostics);
    }
    if let Ok(mut g) = svc.rule_errors.write() {
        *g = errors;
    }
    Ok(())
}

fn indicator_kind(s: &str) -> Option<IndicatorKind> {
    serde_json::from_value(Value::String(s.to_string())).ok()
}

/// Reload enabled, unexpired threat indicators into the engine.
pub async fn reload_threat_intel(state: &AppState) -> anyhow::Result<()> {
    let Some(svc) = super::service(state) else { return Ok(()) };
    let _g = svc.reload_lock.lock().await;
    let rows = sqlx::query(
        "SELECT t.id, t.kind, t.value, t.severity, t.source, t.description, LEAST(t.expires_at, l.valid_until) AS expires_at
         FROM threat_indicators t LEFT JOIN threat_lists l ON l.id = t.list_id
         WHERE t.enabled AND (t.expires_at IS NULL OR t.expires_at > now()) AND (t.list_id IS NULL OR (l.enabled AND l.valid_until > now()))",
    )
    .fetch_all(&state.db)
    .await?;
    let mut list = Vec::with_capacity(rows.len());
    let ti_on = svc.switches.is_on("detect.threat_intel");
    for r in rows.into_iter().filter(|_| ti_on) {
        let Some(kind) = indicator_kind(&r.try_get::<String, _>("kind")?) else { continue };
        list.push(Indicator {
            id: Some(r.try_get::<Uuid, _>("id")?),
            kind,
            value: r.try_get("value")?,
            severity: Severity::from_i16(r.try_get("severity")?),
            source: r.try_get("source")?,
            description: r.try_get("description")?,
            enabled: true,
            expires_at: r.try_get::<Option<DateTime<Utc>>, _>("expires_at")?,
        });
    }
    let engine = svc.engine.clone();
    let n_errors = tokio::task::spawn_blocking(move || {
        let (ti, errors) = ThreatIntel::new(list);
        for e in &errors {
            tracing::warn!(value = %e.value, "threat indicator not loaded: {}", e.message);
        }
        lock_engine(&engine).set_threat_intel(ti);
        errors.len()
    })
    .await?;
    svc.indicator_errors.store(n_errors as u64, Ordering::Relaxed);
    Ok(())
}

/// A suppression row as the detection library sees it.
pub fn suppression_from_row(r: &sqlx::postgres::PgRow) -> Result<Suppression, sqlx::Error> {
    let conditions: Value = r.try_get("conditions")?;
    Ok(Suppression {
        id: Some(r.try_get("id")?),
        name: r.try_get("name")?,
        rule_id: r.try_get("rule_id")?,
        system_id: r.try_get("system_id")?,
        agent_id: r.try_get("agent_id")?,
        conditions: serde_json::from_value(conditions).unwrap_or_default(),
        expires_at: r.try_get("expires_at")?,
        enabled: r.try_get("enabled")?,
    })
}

/// Reload enabled suppressions (oldest first, so the first match is stable).
pub async fn reload_suppressions(state: &AppState) -> anyhow::Result<()> {
    let Some(svc) = super::service(state) else { return Ok(()) };
    let _g = svc.reload_lock.lock().await;
    let rows = sqlx::query(
        "SELECT id, name, rule_id, system_id, agent_id, conditions, expires_at, enabled FROM suppressions
         WHERE enabled AND (expires_at IS NULL OR expires_at > now()) ORDER BY created_at, id",
    )
    .fetch_all(&state.db)
    .await?;
    let mut list = Vec::with_capacity(rows.len());
    for r in &rows {
        list.push(suppression_from_row(r)?);
    }
    let (set, errors) = SuppressionSet::new(list);
    for (i, e) in &errors {
        tracing::warn!(index = i, "suppression not loaded: {e}");
    }
    svc.suppression_errors.store(errors.len() as u64, Ordering::Relaxed);
    if let Ok(mut g) = svc.suppressions.write() {
        *g = Arc::new(set);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_lookup_and_hash() {
        let (src, r) = builtin_source("auth-bruteforce-source").expect("built-in present");
        assert_eq!(r.id, "auth-bruteforce-source");
        assert_eq!(yaml_hash(src).len(), 64);
        assert!(builtin_source("no-such-rule").is_none());
        assert_eq!(indicator_kind("process_name"), Some(IndicatorKind::ProcessName));
        assert_eq!(indicator_kind("bogus"), None);
        let c = RuleColumns::of(&r);
        assert!(c.definition.is_object());
    }
}
