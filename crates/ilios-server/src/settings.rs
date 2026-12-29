//! Typed runtime settings registry behind `GET /settings` and
//! `PUT /settings/{key}`, persisted in the `settings` table.
//!
//! Every key is declared with a description, a type/range and a default
//! (some defaults come from `server.toml`, see [`builtin_definitions`]).
//! Values are cached in memory and refreshed periodically, so reads are cheap:
//! `state.settings.get_i64("retention.events_days")`.
//!
//! Other work packages register their own keys at start with
//! [`Settings::register`] instead of editing this file.

use std::collections::BTreeMap;
use std::sync::RwLock;

use serde_json::{Value, json};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::config::Config;

/// Value type and constraints of a setting.
#[derive(Debug, Clone)]
pub enum SettingKind {
    Bool,
    Int {
        min: i64,
        max: i64,
    },
    Str {
        max_len: usize,
    },
    Enum(&'static [&'static str]),
    /// An http or https address, or empty.
    Url {
        max_len: usize,
    },
}

/// One registered setting.
#[derive(Debug, Clone)]
pub struct SettingDef {
    pub key: &'static str,
    pub description: &'static str,
    pub kind: SettingKind,
    pub default: Value,
}

impl SettingDef {
    /// Check a candidate value; returns the normalized value.
    pub fn validate(&self, v: &Value) -> Result<Value, String> {
        match &self.kind {
            SettingKind::Bool => v.as_bool().map(Value::Bool).ok_or_else(|| "expected true or false".into()),
            SettingKind::Int { min, max } => {
                let n = v.as_i64().ok_or_else(|| "expected an integer".to_string())?;
                if n < *min || n > *max {
                    return Err(format!("must be between {min} and {max}"));
                }
                Ok(json!(n))
            }
            SettingKind::Str { max_len } => {
                let s = v.as_str().ok_or_else(|| "expected a string".to_string())?;
                if s.chars().count() > *max_len {
                    return Err(format!("must be at most {max_len} characters"));
                }
                if s.chars().any(|c| c.is_control()) {
                    return Err("must not contain control characters".into());
                }
                Ok(json!(s))
            }
            SettingKind::Url { max_len } => {
                let s = v.as_str().ok_or_else(|| "expected a string".to_string())?.trim();
                if s.chars().count() > *max_len {
                    return Err(format!("must be at most {max_len} characters"));
                }
                if !s.is_empty() {
                    ilios_notify::http::parse_service_url("value", s).map_err(|e| e.to_string())?;
                }
                Ok(json!(s))
            }
            SettingKind::Enum(allowed) => {
                let s = v.as_str().ok_or_else(|| "expected a string".to_string())?;
                if !allowed.contains(&s) {
                    return Err(format!("must be one of {}", allowed.join(", ")));
                }
                Ok(json!(s))
            }
        }
    }

    fn type_name(&self) -> Value {
        match &self.kind {
            SettingKind::Bool => json!({"type": "bool"}),
            SettingKind::Int { min, max } => json!({"type": "int", "min": min, "max": max}),
            SettingKind::Str { max_len } => json!({"type": "string", "max_len": max_len}),
            SettingKind::Url { max_len } => json!({"type": "string", "max_len": max_len, "format": "url"}),
            SettingKind::Enum(a) => json!({"type": "enum", "values": a}),
        }
    }
}

/// The settings owned by SERVER-FOUNDATION.
pub fn builtin_definitions(cfg: &Config) -> Vec<SettingDef> {
    vec![
        SettingDef {
            key: "retention.events_days",
            description: "Days of events kept; older daily partitions are dropped.",
            kind: SettingKind::Int { min: 1, max: 3650 },
            default: json!(cfg.retention.events_days),
        },
        SettingDef {
            key: "retention.metrics_days",
            description: "Days of metric samples kept.",
            kind: SettingKind::Int { min: 1, max: 3650 },
            default: json!(cfg.retention.metrics_days),
        },
        SettingDef {
            key: "security.require_mfa_for_admins",
            description: "Administrators without MFA may only enrol MFA (and log out) until they do.",
            kind: SettingKind::Bool,
            default: json!(cfg.security.require_mfa_for_admins),
        },
        SettingDef {
            key: "agents.offline_after_secs",
            description: "Seconds without a heartbeat after which an agent is offline. 0 = 3 x its heartbeat interval.",
            kind: SettingKind::Int { min: 0, max: 86_400 },
            default: json!(0),
        },
        SettingDef {
            key: "agents.offline_grace_secs",
            description: "Seconds after the start of the server or an outage of its database before missing agents are reported offline.",
            kind: SettingKind::Int { min: 0, max: 86_400 },
            default: json!(120),
        },
        SettingDef {
            key: "agents.certificate_days",
            description: "Validity of issued agent client certificates (days).",
            kind: SettingKind::Int { min: 1, max: 825 },
            default: json!(90),
        },
        SettingDef {
            key: "enrollment.default_expiry_hours",
            description: "Lifetime of an enrollment token when the request does not specify one.",
            kind: SettingKind::Int { min: 1, max: 8760 },
            default: json!(24),
        },
        SettingDef {
            key: "events.default_range_hours",
            description: "Time window searched by /events when neither from nor to is given.",
            kind: SettingKind::Int { min: 1, max: 8760 },
            default: json!(24),
        },
        SettingDef {
            key: "ingest.max_event_bytes",
            description: "Events whose JSON is larger than this are rejected.",
            kind: SettingKind::Int { min: 1024, max: 4 * 1024 * 1024 },
            default: json!(256 * 1024),
        },
        SettingDef {
            key: "ingest.max_future_skew_secs",
            description: "Event timestamps further in the future are clamped to the receive time and tagged.",
            kind: SettingKind::Int { min: 0, max: 86_400 },
            default: json!(300),
        },
        SettingDef {
            key: "ingest.max_batch_events",
            description: "Maximum number of events accepted in one SendEvents batch.",
            kind: SettingKind::Int { min: 1, max: 100_000 },
            default: json!(5000),
        },
        SettingDef {
            key: "ui.instance_name",
            description: "Name of this ILIOS installation shown in the UI.",
            kind: SettingKind::Str { max_len: 64 },
            default: json!("ILIOS"),
        },
    ]
}

/// Settings store: definitions + cached values.
pub struct Settings {
    defs: RwLock<BTreeMap<&'static str, SettingDef>>,
    values: RwLock<BTreeMap<String, Value>>,
}

impl std::fmt::Debug for Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Settings")
    }
}

/// Failure of [`Settings::set`].
#[derive(Debug, thiserror::Error)]
pub enum SettingsError {
    #[error("unknown setting {0:?}")]
    Unknown(String),
    #[error("invalid value for {key}: {message}")]
    Invalid { key: String, message: String },
    #[error(transparent)]
    Db(#[from] sqlx::Error),
}

impl Settings {
    pub fn new(defs: Vec<SettingDef>) -> Self {
        Settings { defs: RwLock::new(defs.into_iter().map(|d| (d.key, d)).collect()), values: RwLock::new(BTreeMap::new()) }
    }

    /// Register additional settings (other work packages). Existing keys are kept.
    pub fn register(&self, defs: Vec<SettingDef>) {
        if let Ok(mut m) = self.defs.write() {
            for d in defs {
                m.entry(d.key).or_insert(d);
            }
        }
    }

    /// Reload cached values from the database.
    pub async fn reload(&self, db: &PgPool) -> Result<(), sqlx::Error> {
        let rows = sqlx::query("SELECT key, value FROM settings").fetch_all(db).await?;
        let mut m = BTreeMap::new();
        for r in rows {
            m.insert(r.try_get::<String, _>("key")?, r.try_get::<Value, _>("value")?);
        }
        if let Ok(mut v) = self.values.write() {
            *v = m;
        }
        Ok(())
    }

    /// Current value (stored, else default). `Value::Null` for unknown keys.
    pub fn get(&self, key: &str) -> Value {
        let def = self.defs.read().ok().and_then(|d| d.get(key).cloned());
        let stored = self.values.read().ok().and_then(|v| v.get(key).cloned());
        match (def, stored) {
            (Some(d), Some(v)) => d.validate(&v).unwrap_or(d.default),
            (Some(d), None) => d.default,
            (None, Some(v)) => v,
            (None, None) => Value::Null,
        }
    }

    pub fn get_i64(&self, key: &str) -> i64 {
        self.get(key).as_i64().unwrap_or(0)
    }

    pub fn get_bool(&self, key: &str) -> bool {
        self.get(key).as_bool().unwrap_or(false)
    }

    pub fn get_string(&self, key: &str) -> String {
        self.get(key).as_str().unwrap_or_default().to_string()
    }

    /// `{key: {value, default, description, schema}}` for every registered key.
    pub fn list(&self) -> Value {
        let defs = self.defs.read().map(|d| d.clone()).unwrap_or_default();
        let mut out = serde_json::Map::new();
        for (k, d) in defs {
            out.insert(
                k.to_string(),
                json!({ "value": self.get(k), "default": d.default, "description": d.description, "schema": d.type_name() }),
            );
        }
        Value::Object(out)
    }

    /// [`Settings::store`] outside of a transaction: the value applies at once.
    pub async fn set(
        &self,
        db: &mut sqlx::PgConnection,
        key: &str,
        value: &Value,
        user: Option<Uuid>,
    ) -> Result<(Value, Value), SettingsError> {
        let (old, new) = self.store(db, key, value, user).await?;
        if let Ok(mut m) = self.values.write() {
            m.insert(key.to_string(), new.clone());
        }
        Ok((old, new))
    }

    /// Validate and persist; returns `(old, new)` values. The value applies
    /// after [`Settings::reload`], which belongs after the commit.
    pub async fn store(
        &self,
        db: &mut sqlx::PgConnection,
        key: &str,
        value: &Value,
        user: Option<Uuid>,
    ) -> Result<(Value, Value), SettingsError> {
        let def = self.defs.read().ok().and_then(|d| d.get(key).cloned()).ok_or_else(|| SettingsError::Unknown(key.to_string()))?;
        let v = def.validate(value).map_err(|message| SettingsError::Invalid { key: key.to_string(), message })?;
        let old = self.get(key);
        sqlx::query(
            "INSERT INTO settings (key, value, updated_by, updated_at) VALUES ($1, $2, $3, now())
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_by = EXCLUDED.updated_by, updated_at = now()",
        )
        .bind(key)
        .bind(&v)
        .bind(user)
        .execute(db)
        .await?;
        Ok((old, v))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_validation() {
        let s = Settings::new(builtin_definitions(&Config::default()));
        assert_eq!(s.get_i64("retention.events_days"), 30);
        assert!(!s.get_bool("security.require_mfa_for_admins"));
        assert_eq!(s.get("nope"), Value::Null);
        let defs = builtin_definitions(&Config::default());
        let d = defs.iter().find(|d| d.key == "retention.events_days").unwrap();
        assert!(d.validate(&json!(0)).is_err());
        assert!(d.validate(&json!("7")).is_err());
        assert_eq!(d.validate(&json!(7)).unwrap(), json!(7));
        let l = s.list();
        assert_eq!(l["ui.instance_name"]["default"], "ILIOS");
    }
}
