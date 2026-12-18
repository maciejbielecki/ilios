//! Module and plugin manifest validation.
//!
//! [`validate_module_manifest`] is the registry-level check for any module
//! (built-in or plugin): the structural rules of
//! [`ModuleManifest::validate`], a compilable `config_schema`, defaults that
//! satisfy it, parsable dependency requirements and bounded text fields.
//!
//! [`PluginManifest`] is the `manifest.json` of a `.ilpkg` package: a
//! `ModuleManifest` plus a `plugin` section. Its parser is strict (unknown
//! top-level keys are rejected) and [`PluginManifest::validate`] adds the
//! plugin-only rules (reserved id prefixes, no platforms, no permissions,
//! supported ABI version, safe entry file name).

use std::collections::BTreeSet;

use ilios_core::{ModuleKind, ModuleManifest};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::schema::{CompiledSchema, SchemaError};

/// The only plugin ABI version this host implements.
pub const ABI_VERSION: u32 = 1;

/// Maximum size of `manifest.json`.
pub const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
const MAX_NAME_LEN: usize = 128;
const MAX_DESCRIPTION_LEN: usize = 4 * 1024;
const MAX_DOCS_LEN: usize = 64 * 1024;
const MAX_LIST_ITEMS: usize = 64;
const MAX_ITEM_LEN: usize = 128;

/// Module id prefixes reserved for built-in modules (ARCHITECTURE.md §4).
pub const RESERVED_PREFIXES: [&str; 8] = ["windows.", "linux.", "agent.", "core.", "detect.", "ai.", "notify.", "report."];

/// Manifest validation error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ManifestError {
    /// `manifest.json` is not valid JSON or does not have the expected shape.
    #[error("manifest is not valid: {0}")]
    Parse(String),
    /// A manifest rule is violated.
    #[error("manifest is invalid: {0}")]
    Invalid(String),
    /// `config_schema` is unusable or `default_settings` do not satisfy it.
    #[error("manifest {id}: {source}")]
    Schema {
        /// Module id.
        id: String,
        /// Underlying schema error.
        #[source]
        source: SchemaError,
    },
}

fn invalid(msg: impl Into<String>) -> ManifestError {
    ManifestError::Invalid(msg.into())
}

/// Validate any module manifest (built-in or plugin) for the registry.
pub fn validate_module_manifest(m: &ModuleManifest) -> Result<(), ManifestError> {
    m.validate().map_err(ManifestError::Invalid)?;
    semver::Version::parse(&m.version).map_err(|e| invalid(format!("module {}: version {:?}: {e}", m.id, m.version)))?;
    if m.name.chars().count() > MAX_NAME_LEN {
        return Err(invalid(format!("module {}: name longer than {MAX_NAME_LEN} characters", m.id)));
    }
    if m.description.len() > MAX_DESCRIPTION_LEN {
        return Err(invalid(format!("module {}: description longer than {MAX_DESCRIPTION_LEN} bytes", m.id)));
    }
    if m.docs.len() > MAX_DOCS_LEN {
        return Err(invalid(format!("module {}: docs longer than {MAX_DOCS_LEN} bytes", m.id)));
    }
    check_list(&m.id, "capabilities", &m.capabilities, |c| {
        c.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
    })?;
    check_list(&m.id, "permissions", &m.permissions, |p| p.chars().all(|c| !c.is_control()))?;
    if m.dependencies.len() > MAX_LIST_ITEMS {
        return Err(invalid(format!("module {}: more than {MAX_LIST_ITEMS} dependencies", m.id)));
    }
    let mut seen = BTreeSet::new();
    for d in &m.dependencies {
        if d.id == m.id {
            return Err(invalid(format!("module {} depends on itself", m.id)));
        }
        if !seen.insert(d.id.as_str()) {
            return Err(invalid(format!("module {}: dependency {} listed twice", m.id, d.id)));
        }
        crate::deps::parse_requirement(&d.version)
            .map_err(|e| invalid(format!("module {}: dependency {} has invalid version requirement {:?}: {e}", m.id, d.id, d.version)))?;
    }
    let schema = CompiledSchema::compile(&m.config_schema).map_err(|source| ManifestError::Schema { id: m.id.clone(), source })?;
    crate::schema::check_settings_shape(&m.default_settings)
        .and_then(|()| schema.validate(&m.default_settings))
        .map_err(|source| ManifestError::Schema { id: m.id.clone(), source })?;
    Ok(())
}

fn check_list(id: &str, what: &str, items: &[String], ok: impl Fn(&str) -> bool) -> Result<(), ManifestError> {
    if items.len() > MAX_LIST_ITEMS {
        return Err(invalid(format!("module {id}: more than {MAX_LIST_ITEMS} {what}")));
    }
    for it in items {
        if it.is_empty() || it.len() > MAX_ITEM_LEN || !ok(it) {
            return Err(invalid(format!("module {id}: invalid entry {it:?} in {what}")));
        }
    }
    Ok(())
}

/// What a plugin does with events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginKind {
    /// Inspects events and returns detections; may not enrich.
    Detection,
    /// Adds tags/fields to events; may not raise detections.
    Enrichment,
}

impl PluginKind {
    /// Stable string form.
    pub const fn as_str(self) -> &'static str {
        match self {
            PluginKind::Detection => "detection",
            PluginKind::Enrichment => "enrichment",
        }
    }
}

/// The `plugin` section of a plugin `manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginSection {
    /// Plugin ABI version the module was built for (must be [`ABI_VERSION`]).
    pub abi_version: u32,
    /// File name of the WebAssembly module inside the package, e.g. `plugin.wasm`.
    pub entry: String,
    /// What the plugin does.
    pub plugin_kind: PluginKind,
}

/// `manifest.json` of a plugin package: a [`ModuleManifest`] plus [`PluginSection`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PluginManifest {
    /// The module manifest (stored in `modules.manifest`).
    #[serde(flatten)]
    pub module: ModuleManifest,
    /// Plugin-specific metadata.
    pub plugin: PluginSection,
}

/// Top-level keys accepted in a plugin `manifest.json`.
pub const MANIFEST_KEYS: [&str; 15] = [
    "id",
    "name",
    "version",
    "description",
    "kind",
    "platforms",
    "dependencies",
    "config_schema",
    "default_settings",
    "enabled_by_default",
    "capabilities",
    "permissions",
    "docs",
    "plugin",
    "$schema",
];

impl PluginManifest {
    /// Parse `manifest.json` bytes strictly (size limit, unknown keys rejected)
    /// and validate it.
    pub fn parse(bytes: &[u8]) -> Result<Self, ManifestError> {
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(ManifestError::Parse(format!("manifest.json exceeds {MAX_MANIFEST_BYTES} bytes")));
        }
        let value: Value = serde_json::from_slice(bytes).map_err(|e| ManifestError::Parse(e.to_string()))?;
        let obj = value.as_object().ok_or_else(|| ManifestError::Parse("manifest must be a JSON object".into()))?;
        if let Some(k) = obj.keys().find(|k| !MANIFEST_KEYS.contains(&k.as_str())) {
            return Err(ManifestError::Parse(format!("unknown manifest field {k:?}")));
        }
        let m: PluginManifest = serde_json::from_value(value).map_err(|e| ManifestError::Parse(e.to_string()))?;
        m.validate()?;
        Ok(m)
    }

    /// Module id.
    pub fn id(&self) -> &str {
        &self.module.id
    }

    /// All rules for a third-party plugin manifest.
    pub fn validate(&self) -> Result<(), ManifestError> {
        let m = &self.module;
        validate_module_manifest(m)?;
        if let Some(p) = RESERVED_PREFIXES.iter().find(|p| m.id.starts_with(*p)) {
            return Err(invalid(format!("plugin id {:?} uses the reserved built-in prefix {p:?}", m.id)));
        }
        if !matches!(m.kind, ModuleKind::Detection | ModuleKind::Integration) {
            return Err(invalid(format!("plugin {}: kind must be \"detection\" or \"integration\", not {:?}", m.id, m.kind.as_str())));
        }
        if !m.platforms.is_empty() {
            return Err(invalid(format!("plugin {}: plugins run on the server and must not declare platforms", m.id)));
        }
        if !m.permissions.is_empty() {
            return Err(invalid(format!("plugin {}: plugin ABI v{ABI_VERSION} grants no permissions; `permissions` must be empty", m.id)));
        }
        if self.plugin.abi_version != ABI_VERSION {
            return Err(invalid(format!(
                "plugin {}: abi_version {} is not supported (this host implements {ABI_VERSION})",
                m.id, self.plugin.abi_version
            )));
        }
        if !is_safe_entry_name(&self.plugin.entry) {
            return Err(invalid(format!(
                "plugin {}: entry {:?} must be a plain file name [A-Za-z0-9._-] ending in .wasm",
                m.id, self.plugin.entry
            )));
        }
        Ok(())
    }
}

/// `true` for a plain, non-hidden file name ending in `.wasm` that does not
/// collide with the other package entries.
pub fn is_safe_entry_name(name: &str) -> bool {
    name.len() <= 64
        && name.len() > ".wasm".len()
        && name.ends_with(".wasm")
        && !name.starts_with('.')
        && !name.contains("..")
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ilios_core::ModuleDependency;
    use serde_json::json;

    pub(crate) fn sample_json() -> Value {
        json!({
            "id": "acme.sample",
            "name": "Sample",
            "version": "1.0.0",
            "description": "sample plugin",
            "kind": "detection",
            "config_schema": {"type": "object", "properties": {"x": {"type": "integer"}}, "additionalProperties": false},
            "default_settings": {"x": 1},
            "plugin": {"abi_version": 1, "entry": "plugin.wasm", "plugin_kind": "detection"}
        })
    }

    fn parse(v: &Value) -> Result<PluginManifest, ManifestError> {
        PluginManifest::parse(&serde_json::to_vec(v).unwrap())
    }

    #[test]
    fn sample_parses() {
        let m = parse(&sample_json()).unwrap();
        assert_eq!(m.id(), "acme.sample");
        assert_eq!(m.plugin.plugin_kind, PluginKind::Detection);
    }

    #[test]
    fn manifest_keys_cover_module_manifest() {
        let m = ModuleManifest::new("a.b", "n", "1.0.0", ModuleKind::Detection, "d");
        let v = serde_json::to_value(&m).unwrap();
        for k in v.as_object().unwrap().keys() {
            assert!(MANIFEST_KEYS.contains(&k.as_str()), "ModuleManifest gained field {k}; update MANIFEST_KEYS");
        }
    }

    #[test]
    fn rejects_bad_manifests() {
        type Mutation = Box<dyn Fn(&mut Value)>;
        let cases: Vec<(&str, Mutation)> = vec![
            ("unknown key", Box::new(|v| v["evil"] = json!(1))),
            ("reserved prefix", Box::new(|v| v["id"] = json!("detect.sneaky"))),
            ("bad id", Box::new(|v| v["id"] = json!("Bad Id"))),
            ("platforms", Box::new(|v| v["platforms"] = json!(["linux"]))),
            ("permissions", Box::new(|v| v["permissions"] = json!(["root"]))),
            ("abi", Box::new(|v| v["plugin"]["abi_version"] = json!(2))),
            ("entry traversal", Box::new(|v| v["plugin"]["entry"] = json!("../x.wasm"))),
            ("entry not wasm", Box::new(|v| v["plugin"]["entry"] = json!("manifest.json"))),
            ("plugin unknown key", Box::new(|v| v["plugin"]["x"] = json!(1))),
            ("bad plugin_kind", Box::new(|v| v["plugin"]["plugin_kind"] = json!("rootkit"))),
            ("kind", Box::new(|v| v["kind"] = json!("windows"))),
            ("defaults violate schema", Box::new(|v| v["default_settings"] = json!({"x": "str"}))),
            ("bad schema", Box::new(|v| v["config_schema"] = json!({"type": 7}))),
            ("bad semver", Box::new(|v| v["version"] = json!("1.0"))),
            ("bad dep req", Box::new(|v| v["dependencies"] = json!([{"id": "a.b", "version": ">>1"}]))),
            ("self dep", Box::new(|v| v["dependencies"] = json!([{"id": "acme.sample"}]))),
        ];
        for (name, f) in cases {
            let mut v = sample_json();
            f(&mut v);
            assert!(parse(&v).is_err(), "case {name:?} must be rejected");
        }
        assert!(PluginManifest::parse(b"not json").is_err());
        assert!(PluginManifest::parse(&vec![b' '; MAX_MANIFEST_BYTES + 1]).is_err());
    }

    #[test]
    fn builtin_manifest_validation() {
        let mut m = ModuleManifest::new("detect.rules", "Rules", "0.1.0", ModuleKind::Detection, "d");
        assert!(validate_module_manifest(&m).is_ok());
        m.dependencies.push(ModuleDependency { id: "core.x".into(), version: ">=0.1, <2".into(), optional: false });
        assert!(validate_module_manifest(&m).is_ok());
        m.capabilities.push("Bad Cap".into());
        assert!(validate_module_manifest(&m).is_err());
    }

    #[test]
    fn entry_names() {
        assert!(is_safe_entry_name("plugin.wasm"));
        assert!(is_safe_entry_name("exec_from-dir.v1.wasm"));
        for bad in [".wasm", ".x.wasm", "a/b.wasm", "a\\b.wasm", "a..wasm", "x.wat", "", "ä.wasm"] {
            assert!(!is_safe_entry_name(bad), "{bad}");
        }
    }
}
