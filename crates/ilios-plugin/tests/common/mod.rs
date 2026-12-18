//! Shared helpers for the integration tests.
#![allow(dead_code)]

use std::path::PathBuf;

use ed25519_dalek::SigningKey;
use ilios_core::{Event, EventCategory, ProcessInfo};
use ilios_plugin::signature::{self, TrustedSigner};
use ilios_plugin::{Limits, LoadError, LoadedPlugin, Package, PluginHost};
use serde_json::{Value, json};

pub fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests").join("fixtures").join("exec_from_dir")
}

pub fn guest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("guest")
}

pub fn key() -> SigningKey {
    signature::generate_signing_key().unwrap()
}

pub fn trusted(key: &SigningKey) -> TrustedSigner {
    TrustedSigner {
        id: uuid::Uuid::new_v4(),
        name: "test signer".into(),
        public_key: signature::encode_public_key(&key.verifying_key()),
        revoked_at: None,
    }
}

pub fn manifest_json(entry: &str, kind: &str) -> Value {
    json!({
        "id": "test.micro",
        "name": "Micro",
        "version": "0.1.0",
        "description": "micro test plugin",
        "kind": "detection",
        "config_schema": {"type": "object", "properties": {"x": {"type": "integer"}}, "additionalProperties": false},
        "default_settings": {},
        "plugin": {"abi_version": 1, "entry": entry, "plugin_kind": kind}
    })
}

/// Build a signed package from a manifest value and wasm bytes.
pub fn signed_package(manifest: &Value, wasm: Vec<u8>, key: Option<&SigningKey>) -> Vec<u8> {
    let mut p = Package::from_parts(serde_json::to_vec_pretty(manifest).unwrap(), wasm, None, None).unwrap();
    if let Some(k) = key {
        p.sign(k).unwrap();
    }
    p.to_bytes().unwrap()
}

fn wat_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Output data segment lives at this address.
pub const OUT_ADDR: u64 = 4096;

/// Packed `(OUT_ADDR << 32) | len` for an output string.
pub fn packed(len: usize) -> u64 {
    (OUT_ADDR << 32) | len as u64
}

/// A micro plugin in WAT. `on_event` is the body of
/// `(func (param $p i32) (param $l i32) (result i64))`; `{OUT}` in it is
/// replaced by the packed pointer to `output`.
pub struct Micro {
    pub imports: String,
    pub memory: String,
    pub output: String,
    pub init_output: String,
    pub on_event: String,
    pub abi_version: i32,
    pub extra_exports: String,
    pub omit_export: Option<&'static str>,
}

impl Default for Micro {
    fn default() -> Self {
        Micro {
            imports: String::new(),
            memory: "(memory (export \"memory\") 2)".into(),
            output: r#"{"detections":[]}"#.into(),
            init_output: r#"{"ok":true}"#.into(),
            on_event: "(i64.const {OUT})".into(),
            abi_version: 1,
            extra_exports: String::new(),
            omit_export: None,
        }
    }
}

impl Micro {
    pub fn wat(&self) -> String {
        let out = packed(self.output.len());
        let init = (1024u64 << 32) | self.init_output.len() as u64;
        let body = self.on_event.replace("{OUT}", &out.to_string());
        let export = |name: &str| if self.omit_export == Some(name) { String::new() } else { format!("(export \"{name}\")") };
        format!(
            r#"(module
  {imports}
  {memory}
  (global $bump (mut i32) (i32.const 16384))
  (data (i32.const 1024) "{init_data}")
  (data (i32.const {out_addr}) "{out_data}")
  (func {e_abi} (result i32) (i32.const {abi}))
  (func {e_alloc} (param $len i32) (result i32)
    (local $p i32)
    (local.set $p (global.get $bump))
    (global.set $bump (i32.add (global.get $bump) (local.get $len)))
    (local.get $p))
  (func {e_dealloc} (param i32 i32))
  (func {e_init} (param i32 i32) (result i64) (i64.const {init}))
  (func {e_on_event} (param $p i32) (param $l i32) (result i64) {body})
  {extra}
)"#,
            imports = self.imports,
            memory = self.memory,
            init_data = wat_escape(&self.init_output),
            out_addr = OUT_ADDR,
            out_data = wat_escape(&self.output),
            abi = self.abi_version,
            e_abi = export("ilios_abi_version"),
            e_alloc = export("ilios_alloc"),
            e_dealloc = export("ilios_dealloc"),
            e_init = export("ilios_init"),
            e_on_event = export("ilios_on_event"),
            init = init,
            body = body,
            extra = self.extra_exports,
        )
    }

    pub fn wasm(&self) -> Vec<u8> {
        wat::parse_str(self.wat()).unwrap()
    }

    /// Sign with a fresh key and load with `limits`.
    pub fn load(&self, limits: Limits) -> Result<LoadedPlugin, LoadError> {
        let k = key();
        let pkg = signed_package(&manifest_json("micro.wasm", "detection"), self.wasm(), Some(&k));
        PluginHost::load(&pkg, &[trusted(&k)], limits)
    }

    /// Load and init with `{}`.
    pub fn running(&self, limits: Limits) -> LoadedPlugin {
        let mut p = self.load(limits).unwrap();
        p.init(&json!({})).unwrap();
        p
    }
}

pub fn process_event(exe: &str) -> Event {
    let mut e = Event::new("linux.procfs", EventCategory::Process, "process_start").process(ProcessInfo {
        pid: Some(4242),
        name: Some(exe.rsplit(['/', '\\']).next().unwrap_or(exe).to_string()),
        exe: Some(exe.to_string()),
        user: Some("www-data".into()),
        ..Default::default()
    });
    e.host = "web-01".into();
    e
}
