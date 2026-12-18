//! A loaded detection plugin as a pipeline [`ExternalDetector`].
//!
//! Every event of a batch is passed to the plugin's `on_event` inside the
//! WebAssembly sandbox (fuel, memory and output limits from
//! `ilios_plugin::Limits`). Plugin output is mapped to detections:
//!
//! * `rule_id` = `<plugin id>:<plugin rule id>`, `rule_name` = title,
//! * `group_key` = `plugin:<plugin id>:<group key or rule id:host>`,
//! * tags `plugin`, `plugin:<plugin id>`, context gains `plugin_id`/`plugin_version`,
//! * a deterministic id from (plugin id, rule id, event id).
//!
//! The pipeline stores them with `source = plugin`. Plugin faults count
//! towards auto-disable in the plugin lifecycle; the health loop persists it.

use std::sync::{Arc, Mutex};

use ilios_core::{HealthState, ModuleHealth};
use ilios_detect::{Detection, DetectionSource};
use ilios_plugin::{LoadedPlugin, PluginDetection};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::Notify;

use crate::ingest::IngestedBatch;
use crate::pipeline::hooks::ExternalDetector;

/// Detection category of plugin detections without a usable `context.category`.
pub const DEFAULT_CATEGORY: &str = "plugin";

pub struct PluginDetector {
    id: String,
    version: String,
    name: String,
    plugin: Mutex<LoadedPlugin>,
    poke: Arc<Notify>,
}

impl PluginDetector {
    pub fn new(plugin: LoadedPlugin, poke: Arc<Notify>) -> Self {
        let m = &plugin.manifest().module;
        let (id, version) = (m.id.clone(), m.version.clone());
        PluginDetector { name: format!("plugin:{id}"), id, version, plugin: Mutex::new(plugin), poke }
    }

    pub fn plugin_id(&self) -> &str {
        &self.id
    }

    /// Name in the external-detector registry.
    pub fn detector_name(&self) -> &str {
        &self.name
    }

    pub fn health_snapshot(&self) -> ModuleHealth {
        self.plugin.lock().map(|p| p.health_snapshot()).unwrap_or_else(|_| poisoned())
    }

    /// Current health (may call the guest; run on a blocking thread) and
    /// whether the sandbox auto-disabled the plugin.
    pub fn health(&self) -> (ModuleHealth, bool) {
        match self.plugin.lock() {
            Ok(mut p) => {
                let h = p.health();
                let auto = p.lifecycle().auto_disabled();
                for l in p.take_logs() {
                    tracing::debug!(plugin = %self.id, level = ?l.level, "plugin log: {}", l.message);
                }
                (h, auto)
            }
            Err(_) => (poisoned(), true),
        }
    }

    pub fn disable(&self, reason: &str) {
        if let Ok(mut p) = self.plugin.lock() {
            p.disable(reason);
        }
    }

    /// Re-initialise with new settings (blocking).
    pub fn reinit(&self, settings: &Value) -> Result<(), String> {
        let mut p = self.plugin.lock().map_err(|_| "plugin state is poisoned".to_string())?;
        p.init(settings).map_err(|e| e.to_string())
    }

    fn map(&self, ev: &ilios_core::Event, d: PluginDetection) -> Detection {
        let rule_id = format!("{}:{}", self.id, d.rule_id);
        let mut h = Sha256::new();
        h.update(self.id.as_bytes());
        h.update([0]);
        h.update(d.rule_id.as_bytes());
        h.update([0]);
        h.update(ev.id.as_bytes());
        let digest = h.finalize();
        let mut b = [0u8; 16];
        b.copy_from_slice(&digest[..16]);
        let id = uuid::Builder::from_custom_bytes(b).into_uuid();
        let group = d.group_key.clone().unwrap_or_else(|| format!("{}:{}", d.rule_id, ev.host));
        let mut context = match d.context {
            Some(Value::Object(m)) => m,
            Some(other) => [("value".to_string(), other)].into_iter().collect(),
            None => serde_json::Map::new(),
        };
        let category = context
            .get("category")
            .and_then(Value::as_str)
            .filter(|c| !c.is_empty() && c.len() <= 64 && c.chars().all(|ch| ch.is_ascii_lowercase() || ch == '_'))
            .unwrap_or(DEFAULT_CATEGORY)
            .to_string();
        context.insert("plugin_id".into(), json!(self.id));
        context.insert("plugin_version".into(), json!(self.version));
        context.insert("plugin_rule_id".into(), json!(d.rule_id));
        Detection {
            id,
            ts: ev.ts,
            rule_name: d.title.clone(),
            rule_id,
            source: DetectionSource::Rule, // stored as `plugin` by the pipeline (Incoming::external)
            severity: d.severity,
            confidence: d.confidence.clamp(0.0, 1.0) as f32,
            category,
            mitre: Vec::new(),
            tags: vec!["plugin".into(), format!("plugin:{}", self.id)],
            system_id: ev.system_id,
            agent_id: ev.agent_id,
            host: ev.host.clone(),
            title: d.title,
            summary: d.summary,
            potential_impact: String::new(),
            recommended_response: String::new(),
            group_key: format!("plugin:{}:{group}", self.id),
            event_ids: vec![ev.id],
            context: Value::Object(context),
        }
    }
}

fn poisoned() -> ModuleHealth {
    ModuleHealth { state: HealthState::Failed, detail: "plugin state is poisoned".into(), ..Default::default() }
}

impl ExternalDetector for PluginDetector {
    fn name(&self) -> &str {
        &self.name
    }

    fn process(&self, batch: &IngestedBatch) -> Vec<Detection> {
        let Ok(mut p) = self.plugin.lock() else { return Vec::new() };
        if !p.lifecycle().is_active() {
            return Vec::new();
        }
        let mut out = Vec::new();
        for ev in &batch.events {
            match p.on_event(ev) {
                Ok(o) => out.extend(o.detections.into_iter().map(|d| self.map(ev, d))),
                Err(e) => {
                    if e.is_plugin_fault() {
                        tracing::warn!(plugin = %self.id, "plugin call failed: {e}");
                    }
                    if !p.lifecycle().is_active() {
                        // auto-disabled: let the health loop persist it now
                        self.poke.notify_one();
                        break;
                    }
                }
            }
        }
        out
    }
}
