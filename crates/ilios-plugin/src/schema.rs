//! JSON Schema validation of module settings.
//!
//! Every module manifest carries a `config_schema` (JSON Schema, draft
//! 2020-12 by default) and `default_settings`. The server validates every
//! module configuration change with [`validate_settings`]; manifests are
//! checked with [`crate::manifest::validate_module_manifest`], which also
//! verifies that the defaults satisfy the schema.
//!
//! Security properties:
//! * external `$ref`s are never fetched (no network, no file system access) —
//!   only the standard JSON Schema meta-schemas bundled with the validator and
//!   definitions inside the schema itself can be referenced;
//! * schema size is bounded ([`MAX_SCHEMA_BYTES`]);
//! * `pattern` uses Rust's linear-time regex engine (no catastrophic
//!   backtracking).

use std::fmt;

use boon::{Compiler, Draft, SchemaIndex, Schemas, UrlLoader, ValidationError};
use ilios_core::ModuleManifest;
use serde::Serialize;
use serde_json::Value;

/// Maximum serialized size of a `config_schema`.
pub const MAX_SCHEMA_BYTES: usize = 256 * 1024;
/// Maximum serialized size of a module `settings` object.
pub const MAX_SETTINGS_BYTES: usize = 1024 * 1024;
/// At most this many violations are reported for one validation.
pub const MAX_REPORTED_VIOLATIONS: usize = 50;

/// Internal base URI under which a module schema is registered. The `.invalid`
/// TLD guarantees it can never resolve to a real host.
const SCHEMA_URI: &str = "https://schemas.ilios.invalid/module-config.json";

/// One schema violation: where in the settings object, and what is wrong.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Violation {
    /// JSON Pointer into the validated settings (`""` = the root object).
    pub path: String,
    /// Human-readable description.
    pub message: String,
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.path.is_empty() { write!(f, "(root): {}", self.message) } else { write!(f, "{}: {}", self.path, self.message) }
    }
}

/// Errors produced by schema compilation or settings validation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SchemaError {
    /// The `config_schema` itself is not a usable JSON Schema.
    #[error("invalid config_schema: {0}")]
    InvalidSchema(String),
    /// The settings value does not satisfy the schema.
    #[error("settings do not match the module's config_schema: {}", join(.0))]
    Invalid(Vec<Violation>),
}

impl SchemaError {
    /// Violations for [`SchemaError::Invalid`], empty otherwise.
    pub fn violations(&self) -> &[Violation] {
        match self {
            SchemaError::Invalid(v) => v,
            SchemaError::InvalidSchema(_) => &[],
        }
    }
}

fn join(v: &[Violation]) -> String {
    v.iter().map(ToString::to_string).collect::<Vec<_>>().join("; ")
}

/// Loader that refuses every external document.
struct NoExternalRefs;

impl UrlLoader for NoExternalRefs {
    fn load(&self, url: &str) -> Result<Value, Box<dyn std::error::Error>> {
        Err(format!("external schema references are not allowed: {url}").into())
    }
}

/// A compiled module configuration schema; compile once, validate many times.
pub struct CompiledSchema {
    schemas: Schemas,
    index: SchemaIndex,
}

impl fmt::Debug for CompiledSchema {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompiledSchema").finish_non_exhaustive()
    }
}

impl CompiledSchema {
    /// Compile a `config_schema`. The schema must be a JSON object, at most
    /// [`MAX_SCHEMA_BYTES`] serialized, valid against its meta-schema (draft
    /// 2020-12 unless `$schema` says otherwise) and self-contained.
    pub fn compile(schema: &Value) -> Result<Self, SchemaError> {
        if !schema.is_object() {
            return Err(SchemaError::InvalidSchema("config_schema must be a JSON object".into()));
        }
        let size = serde_json::to_vec(schema).map(|v| v.len()).unwrap_or(usize::MAX);
        if size > MAX_SCHEMA_BYTES {
            return Err(SchemaError::InvalidSchema(format!("config_schema is {size} bytes, limit is {MAX_SCHEMA_BYTES}")));
        }
        let mut compiler = Compiler::new();
        compiler.set_default_draft(Draft::V2020_12);
        compiler.use_loader(Box::new(NoExternalRefs));
        compiler.enable_format_assertions();
        compiler.add_resource(SCHEMA_URI, schema.clone()).map_err(|e| SchemaError::InvalidSchema(e.to_string()))?;
        let mut schemas = Schemas::new();
        let index = compiler.compile(SCHEMA_URI, &mut schemas).map_err(|e| SchemaError::InvalidSchema(e.to_string()))?;
        Ok(CompiledSchema { schemas, index })
    }

    /// Validate an instance; on failure returns up to
    /// [`MAX_REPORTED_VIOLATIONS`] leaf violations.
    pub fn validate(&self, instance: &Value) -> Result<(), SchemaError> {
        match self.schemas.validate(instance, self.index) {
            Ok(()) => Ok(()),
            Err(e) => {
                let mut out = Vec::new();
                collect_leaves(&e, &mut out);
                if out.is_empty() {
                    out.push(Violation { path: e.instance_location.to_string(), message: e.kind.to_string() });
                }
                Err(SchemaError::Invalid(out))
            }
        }
    }
}

fn collect_leaves(e: &ValidationError<'_, '_>, out: &mut Vec<Violation>) {
    if out.len() >= MAX_REPORTED_VIOLATIONS {
        return;
    }
    if e.causes.is_empty() {
        out.push(Violation { path: e.instance_location.to_string(), message: e.kind.to_string() });
        return;
    }
    for c in &e.causes {
        collect_leaves(c, out);
    }
}

/// Validate a module `settings` object against the manifest's
/// `config_schema`. This is what the server runs for every module
/// configuration change (global, system or agent layer).
pub fn validate_settings(manifest: &ModuleManifest, settings: &Value) -> Result<(), SchemaError> {
    check_settings_shape(settings)?;
    CompiledSchema::compile(&manifest.config_schema)?.validate(settings)
}

/// Structural checks applied before schema validation: settings are a JSON
/// object of bounded size.
pub(crate) fn check_settings_shape(settings: &Value) -> Result<(), SchemaError> {
    if !settings.is_object() {
        return Err(SchemaError::Invalid(vec![Violation { path: String::new(), message: "settings must be a JSON object".into() }]));
    }
    let size = serde_json::to_vec(settings).map(|v| v.len()).unwrap_or(usize::MAX);
    if size > MAX_SETTINGS_BYTES {
        return Err(SchemaError::Invalid(vec![Violation {
            path: String::new(),
            message: format!("settings are {size} bytes, limit is {MAX_SETTINGS_BYTES}"),
        }]));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ilios_core::ModuleKind;
    use serde_json::json;

    fn manifest(schema: Value) -> ModuleManifest {
        let mut m = ModuleManifest::new("detect.test", "t", "0.1.0", ModuleKind::Detection, "d");
        m.config_schema = schema;
        m
    }

    #[test]
    fn valid_and_invalid_settings() {
        let m = manifest(json!({
            "type": "object",
            "properties": {
                "interval_secs": {"type": "integer", "minimum": 1, "maximum": 3600},
                "paths": {"type": "array", "items": {"type": "string"}, "minItems": 1}
            },
            "required": ["paths"],
            "additionalProperties": false
        }));
        assert!(validate_settings(&m, &json!({"paths": ["/etc"], "interval_secs": 10})).is_ok());
        let err = validate_settings(&m, &json!({"interval_secs": 0, "bogus": 1})).unwrap_err();
        let v = err.violations();
        assert!(v.len() >= 2, "{v:?}");
        assert!(v.iter().any(|x| x.path == "/interval_secs"), "{v:?}");
        assert!(validate_settings(&m, &json!([1])).is_err());
    }

    #[test]
    fn invalid_schema_is_rejected() {
        assert!(matches!(CompiledSchema::compile(&json!({"type": 5})), Err(SchemaError::InvalidSchema(_))));
        assert!(matches!(CompiledSchema::compile(&json!("x")), Err(SchemaError::InvalidSchema(_))));
    }

    #[test]
    fn external_refs_are_not_loaded() {
        let e = CompiledSchema::compile(&json!({"$ref": "https://example.com/schema.json"})).unwrap_err();
        assert!(matches!(e, SchemaError::InvalidSchema(_)));
        let e = CompiledSchema::compile(&json!({"$ref": "file:///etc/passwd"})).unwrap_err();
        assert!(matches!(e, SchemaError::InvalidSchema(_)));
        // Internal references and the bundled meta-schema work.
        let s = CompiledSchema::compile(&json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$defs": {"port": {"type": "integer", "minimum": 1, "maximum": 65535}},
            "type": "object",
            "properties": {"port": {"$ref": "#/$defs/port"}}
        }))
        .unwrap();
        assert!(s.validate(&json!({"port": 22})).is_ok());
        assert!(s.validate(&json!({"port": 0})).is_err());
    }

    #[test]
    fn oversize_schema_rejected() {
        let big = "x".repeat(MAX_SCHEMA_BYTES);
        assert!(CompiledSchema::compile(&json!({"description": big})).is_err());
    }
}
