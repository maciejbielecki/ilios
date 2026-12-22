//! Configuration contract for the server and the UI: channel kind catalog
//! with JSON Schemas, validation, secret masking and secret-preserving merge.
//!
//! Every kind's schema, its validation and its list of secret fields come
//! from one internal kind specification, so they cannot drift apart.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::error::NotifyError;
use crate::providers;

/// Value that replaces secrets in masked configurations (`config_public`).
pub const MASK: &str = "********";

/// All channel kinds, in display order. Matches the `notification_channels.kind` CHECK constraint.
pub const KINDS: [&str; 8] = ["telegram", "discord", "slack", "matrix", "smtp", "gotify", "ntfy", "webhook"];

/// Catalog entry served by `GET /notifications/channel-kinds`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChannelKind {
    pub kind: String,
    pub label: String,
    pub description: String,
    /// JSON Schema (draft 2020-12) of the channel's `config` object. Secret
    /// fields carry `"x-secret": true` (and `"format": "password"` for strings).
    pub config_schema: Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FieldType {
    String,
    /// Multi-line string (PEM, templates).
    Text,
    Integer {
        min: i64,
        max: i64,
    },
    Boolean,
    Enum(&'static [&'static str]),
    StringList,
    /// Object with string values (HTTP headers).
    StringMap,
}

/// One configuration field.
#[derive(Debug, Clone)]
pub(crate) struct FieldSpec {
    pub name: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub ty: FieldType,
    pub required: bool,
    pub secret: bool,
    pub default: Option<Value>,
    pub format: Option<&'static str>,
}

pub(crate) fn field(name: &'static str, ty: FieldType, title: &'static str, description: &'static str) -> FieldSpec {
    FieldSpec { name, title, description, ty, required: false, secret: false, default: None, format: None }
}

impl FieldSpec {
    pub fn required(mut self) -> Self {
        self.required = true;
        self
    }
    pub fn secret(mut self) -> Self {
        self.secret = true;
        self
    }
    pub fn default(mut self, v: Value) -> Self {
        self.default = Some(v);
        self
    }
    pub fn format(mut self, f: &'static str) -> Self {
        self.format = Some(f);
        self
    }

    fn schema(&self) -> Value {
        let mut s = Map::new();
        s.insert("title".into(), json!(self.title));
        s.insert("description".into(), json!(self.description));
        match self.ty {
            FieldType::String => {
                s.insert("type".into(), json!("string"));
            }
            FieldType::Text => {
                s.insert("type".into(), json!("string"));
                s.insert("x-multiline".into(), json!(true));
            }
            FieldType::Integer { min, max } => {
                s.insert("type".into(), json!("integer"));
                s.insert("minimum".into(), json!(min));
                s.insert("maximum".into(), json!(max));
            }
            FieldType::Boolean => {
                s.insert("type".into(), json!("boolean"));
            }
            FieldType::Enum(values) => {
                s.insert("type".into(), json!("string"));
                s.insert("enum".into(), json!(values));
            }
            FieldType::StringList => {
                s.insert("type".into(), json!("array"));
                s.insert("items".into(), json!({"type": "string"}));
            }
            FieldType::StringMap => {
                s.insert("type".into(), json!("object"));
                s.insert("additionalProperties".into(), json!({"type": "string"}));
            }
        }
        if let Some(f) = self.format {
            s.insert("format".into(), json!(f));
        }
        if self.secret {
            s.insert("x-secret".into(), json!(true));
            if matches!(self.ty, FieldType::String | FieldType::Text) {
                s.insert("format".into(), json!("password"));
            }
            s.insert("writeOnly".into(), json!(true));
        }
        if let Some(d) = &self.default {
            s.insert("default".into(), d.clone());
        }
        Value::Object(s)
    }

    fn check(&self, v: &Value) -> Result<(), String> {
        let ok = match self.ty {
            FieldType::String | FieldType::Text => v.is_string(),
            FieldType::Integer { min, max } => v.as_i64().is_some_and(|i| (min..=max).contains(&i)),
            FieldType::Boolean => v.is_boolean(),
            FieldType::Enum(values) => v.as_str().is_some_and(|s| values.contains(&s)),
            FieldType::StringList => v.as_array().is_some_and(|a| a.iter().all(Value::is_string)),
            FieldType::StringMap => v.as_object().is_some_and(|o| o.values().all(Value::is_string)),
        };
        if ok {
            return Ok(());
        }
        Err(match self.ty {
            FieldType::String | FieldType::Text => format!("{} must be a string", self.name),
            FieldType::Integer { min, max } => format!("{} must be an integer between {min} and {max}", self.name),
            FieldType::Boolean => format!("{} must be true or false", self.name),
            FieldType::Enum(values) => format!("{} must be one of {}", self.name, values.join(", ")),
            FieldType::StringList => format!("{} must be a list of strings", self.name),
            FieldType::StringMap => format!("{} must be an object with string values", self.name),
        })
    }
}

/// Specification of one channel kind.
#[derive(Debug, Clone)]
pub(crate) struct KindSpec {
    pub kind: &'static str,
    pub label: &'static str,
    pub description: &'static str,
    pub fields: Vec<FieldSpec>,
    /// Extra schema keywords (e.g. `allOf` with `if`/`then` for mode-dependent requirements).
    pub extra_schema: Option<Value>,
}

impl KindSpec {
    pub fn schema(&self) -> Value {
        let mut props = Map::new();
        for f in &self.fields {
            props.insert(f.name.into(), f.schema());
        }
        let required: Vec<&str> = self.fields.iter().filter(|f| f.required).map(|f| f.name).collect();
        let order: Vec<&str> = self.fields.iter().map(|f| f.name).collect();
        let mut s = json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": self.label,
            "description": self.description,
            "type": "object",
            "properties": props,
            "required": required,
            "additionalProperties": false,
            "x-order": order,
        });
        if let (Some(Value::Object(extra)), Some(obj)) = (&self.extra_schema, s.as_object_mut()) {
            for (k, v) in extra {
                obj.insert(k.clone(), v.clone());
            }
        }
        s
    }

    fn field(&self, name: &str) -> Option<&FieldSpec> {
        self.fields.iter().find(|f| f.name == name)
    }

    /// Generic structural validation (types, ranges, enums, required, unknown keys).
    /// `null` is treated as "absent".
    pub fn check(&self, cfg: &Value) -> Result<(), NotifyError> {
        let obj = cfg.as_object().ok_or_else(|| NotifyError::InvalidConfig(format!("{} config must be a JSON object", self.kind)))?;
        for (k, v) in obj {
            let f = self.field(k).ok_or_else(|| NotifyError::InvalidConfig(format!("unknown field {k:?} for {} channel", self.kind)))?;
            if !v.is_null() {
                f.check(v).map_err(NotifyError::InvalidConfig)?;
                if f.secret && v.as_str() == Some(MASK) {
                    return Err(NotifyError::InvalidConfig(format!("{k} contains the mask placeholder instead of a real value")));
                }
            }
        }
        for f in self.fields.iter().filter(|f| f.required) {
            let present = match obj.get(f.name) {
                None | Some(Value::Null) => false,
                Some(Value::String(s)) => !s.trim().is_empty(),
                Some(Value::Array(a)) => !a.is_empty(),
                Some(_) => true,
            };
            if !present {
                return Err(NotifyError::InvalidConfig(format!("{} is required", f.name)));
            }
        }
        Ok(())
    }
}

/// Typed read access to a structurally validated config object.
pub(crate) struct Cfg<'a> {
    spec: &'a KindSpec,
    obj: &'a Map<String, Value>,
}

impl<'a> Cfg<'a> {
    /// Validate structurally, then wrap.
    pub fn new(spec: &'a KindSpec, v: &'a Value) -> Result<Self, NotifyError> {
        spec.check(v)?;
        let obj = v.as_object().ok_or_else(|| NotifyError::InvalidConfig("config must be an object".into()))?;
        Ok(Cfg { spec, obj })
    }

    fn raw(&self, name: &str) -> Option<&'a Value> {
        self.obj.get(name).filter(|v| !v.is_null())
    }

    fn default_of(&self, name: &str) -> Option<Value> {
        self.spec.field(name).and_then(|f| f.default.clone())
    }

    /// Trimmed non-empty string, or the default.
    pub fn str(&self, name: &str) -> Option<String> {
        match self.raw(name).and_then(Value::as_str) {
            Some(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
            Some(_) => None,
            None => self.default_of(name).and_then(|d| d.as_str().map(str::to_string)),
        }
    }

    /// String kept verbatim (secrets, templates, PEM): not trimmed, empty -> None.
    pub fn raw_str(&self, name: &str) -> Option<String> {
        match self.raw(name).and_then(Value::as_str) {
            Some("") => None,
            Some(s) => Some(s.to_string()),
            None => self.default_of(name).and_then(|d| d.as_str().map(str::to_string)),
        }
    }

    pub fn req_str(&self, name: &str) -> Result<String, NotifyError> {
        self.str(name).ok_or_else(|| NotifyError::InvalidConfig(format!("{name} is required")))
    }

    pub fn int(&self, name: &str) -> Option<i64> {
        self.raw(name).and_then(Value::as_i64).or_else(|| self.default_of(name).and_then(|d| d.as_i64()))
    }

    pub fn bool(&self, name: &str) -> bool {
        self.raw(name).and_then(Value::as_bool).or_else(|| self.default_of(name).and_then(|d| d.as_bool())).unwrap_or(false)
    }

    pub fn list(&self, name: &str) -> Vec<String> {
        self.raw(name)
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect())
            .unwrap_or_default()
    }

    pub fn map(&self, name: &str) -> Vec<(String, String)> {
        self.raw(name)
            .and_then(Value::as_object)
            .map(|o| o.iter().filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string()))).collect())
            .unwrap_or_default()
    }
}

/// Shared optional field: PEM bundle of CA certificates for self-hosted services.
pub(crate) fn ca_field() -> FieldSpec {
    field(
        "tls_ca_pem",
        FieldType::Text,
        "Custom CA certificate (PEM)",
        "Only for servers using a private CA or a self-signed certificate. When set, ONLY these \
         certificates are trusted for this channel instead of the system trust store.",
    )
}

fn spec_for(kind: &str) -> Result<KindSpec, NotifyError> {
    Ok(match kind {
        "telegram" => providers::telegram::spec(),
        "discord" => providers::discord::spec(),
        "slack" => providers::slack::spec(),
        "matrix" => providers::matrix::spec(),
        "smtp" => providers::smtp::spec(),
        "gotify" => providers::gotify::spec(),
        "ntfy" => providers::ntfy::spec(),
        "webhook" => providers::webhook::spec(),
        other => return Err(NotifyError::InvalidConfig(format!("unknown channel kind {other:?}"))),
    })
}

/// The catalog of channel kinds with their configuration schemas.
pub fn channel_kinds() -> Vec<ChannelKind> {
    KINDS
        .iter()
        .filter_map(|k| spec_for(k).ok())
        .map(|s| ChannelKind {
            kind: s.kind.to_string(),
            label: s.label.to_string(),
            description: s.description.to_string(),
            config_schema: s.schema(),
        })
        .collect()
}

/// JSON Schema of one kind.
pub fn config_schema(kind: &str) -> Result<Value, NotifyError> {
    Ok(spec_for(kind)?.schema())
}

/// Validate a full (unmasked) configuration: structure plus provider-specific
/// rules (URL schemes, addresses, mode-dependent requirements). Performs no I/O.
pub fn validate_config(kind: &str, config: &Value) -> Result<(), NotifyError> {
    crate::providers::build_channel_with(kind, config, &crate::ChannelOptions::default()).map(|_| ())
}

/// Names of the secret fields of a kind.
pub fn secret_fields(kind: &str) -> Result<Vec<&'static str>, NotifyError> {
    Ok(spec_for(kind)?.fields.iter().filter(|f| f.secret).map(|f| f.name).collect())
}

/// Replace secret values with [`MASK`] (for `config_public` and API reads).
/// Absent/empty secrets stay absent/empty so the UI can tell "not set" from "set".
pub fn mask_secrets(kind: &str, config: &Value) -> Result<Value, NotifyError> {
    let spec = spec_for(kind)?;
    let mut out = config.clone();
    if let Some(obj) = out.as_object_mut() {
        for f in spec.fields.iter().filter(|f| f.secret) {
            if let Some(v) = obj.get_mut(f.name) {
                mask_value(v);
            }
        }
    }
    Ok(out)
}

fn mask_value(v: &mut Value) {
    match v {
        Value::String(s) if !s.is_empty() => *s = MASK.to_string(),
        Value::Object(m) => {
            for inner in m.values_mut() {
                mask_value(inner);
            }
        }
        Value::Array(a) => {
            for inner in a.iter_mut() {
                mask_value(inner);
            }
        }
        _ => {}
    }
}

/// The field that says which server the secrets of a kind are sent to.
fn destination_field(kind: &str) -> Option<&'static str> {
    match kind {
        "gotify" | "ntfy" => Some("server_url"),
        "matrix" => Some("homeserver_url"),
        "slack" | "telegram" => Some("api_base_url"),
        "smtp" => Some("host"), // plus port and security, see `server`
        "webhook" => Some("url"),
        // the URL is the secret itself
        _ => None,
    }
}

/// Merge a PATCH `config` into the stored full configuration.
///
/// Shallow merge: keys present in `patch` replace stored values, `null`
/// removes a key, omitted keys are kept. For secret fields the value
/// [`MASK`] means "keep the stored value"; for secret maps (webhook headers)
/// this applies per entry. A masked value with nothing stored to keep is an
/// error, and so is a stored secret kept while the destination server changes:
/// it would be sent to an address its owner never chose. The result is
/// **not** validated; call [`validate_config`] next.
pub fn merge_secrets(kind: &str, old_full: &Value, patch: &Value) -> Result<Value, NotifyError> {
    let spec = spec_for(kind)?;
    let patch_obj = patch.as_object().ok_or_else(|| NotifyError::InvalidConfig("config patch must be a JSON object".into()))?;
    let old = old_full.as_object().cloned().unwrap_or_default();
    let mut out = old.clone();
    for (k, v) in patch_obj {
        let secret = spec.field(k).is_some_and(|f| f.secret);
        if v.is_null() {
            out.remove(k);
            continue;
        }
        if !secret {
            out.insert(k.clone(), v.clone());
            continue;
        }
        match v {
            Value::String(s) if s == MASK => {
                if !out.get(k).is_some_and(|o| !o.is_null()) {
                    return Err(NotifyError::InvalidConfig(format!("{k}: masked value given but no stored value")));
                }
            }
            Value::Object(pm) => {
                let old_map = out.get(k).and_then(Value::as_object).cloned().unwrap_or_default();
                let mut merged = Map::new();
                for (hk, hv) in pm {
                    if hv.as_str() == Some(MASK) {
                        let kept = old_map
                            .get(hk)
                            .cloned()
                            .ok_or_else(|| NotifyError::InvalidConfig(format!("{k}.{hk}: masked value given but no stored value")))?;
                        merged.insert(hk.clone(), kept);
                    } else if !hv.is_null() {
                        merged.insert(hk.clone(), hv.clone());
                    }
                }
                out.insert(k.clone(), Value::Object(merged));
            }
            other => {
                out.insert(k.clone(), other.clone());
            }
        }
    }
    if let Some(dest) = destination_field(kind) {
        let server = |c: &Map<String, Value>| {
            let v = c.get(dest).and_then(Value::as_str).filter(|s| !s.trim().is_empty()).map(str::to_string);
            let v = v.or_else(|| spec.field(dest).and_then(|f| f.default.as_ref()).and_then(Value::as_str).map(str::to_string));
            let host = v.map(|s| match url::Url::parse(s.trim()) {
                Ok(u) if u.has_host() => u.origin().ascii_serialization(),
                _ => s.trim().to_ascii_lowercase(),
            });
            // Another port is another program, and a weaker security mode shows
            // the stored password to the network.
            let or_default = |k: &str| c.get(k).filter(|v| !v.is_null()).cloned().or_else(|| spec.field(k).and_then(|f| f.default.clone()));
            let endpoint = (kind == "smtp").then(|| ["port", "security"].map(or_default));
            (host, endpoint)
        };
        if !old.is_empty() && server(&old) != server(&out) {
            for f in spec.fields.iter().filter(|f| f.secret) {
                let supplied = |v: &Value| match v {
                    Value::Object(m) => m.values().all(|h| h.as_str() != Some(MASK)),
                    v => v.as_str() != Some(MASK),
                };
                let stored = |v: &Value| match v {
                    Value::Object(m) => !m.is_empty(),
                    v => v.as_str().is_some_and(|s| !s.is_empty()),
                };
                if old.get(f.name).is_some_and(stored) && !patch_obj.get(f.name).is_some_and(supplied) {
                    return Err(NotifyError::InvalidConfig(format!(
                        "{} changes to another server: enter {} again (a stored secret is never sent to a new address)",
                        if kind == "smtp" { "host, port or connection security" } else { dest },
                        f.name
                    )));
                }
            }
        }
    }
    Ok(Value::Object(out))
}
