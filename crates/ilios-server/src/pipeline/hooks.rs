//! External detector hook (shared interface with the AI-NOTIFY work package).
//!
//! Server-side code that is not a YAML rule — today the plugin host — can
//! contribute detections for every ingested batch. Implement
//! [`ExternalDetector`] and register it in the registry kept in
//! [`AppState::ext`]:
//!
//! ```ignore
//! crate::pipeline::hooks::external_detectors(&state).register(Arc::new(MyDetector));
//! ```
//!
//! The pipeline calls [`ExternalDetector::process`] on a blocking thread for
//! every batch after the rule engine. Returned detections go through the same
//! path as rule detections (identity fill-in, suppression, persistence,
//! grouping into incidents, timeline, bus events) and are stored with
//! `source = plugin`. A detector that panics is caught, logged and skipped
//! for that batch; it does not stop the pipeline.

use std::sync::{Arc, RwLock};

use ilios_detect::Detection;

use crate::ingest::IngestedBatch;
use crate::state::AppState;

/// A server-side detection source outside the rule engine.
pub trait ExternalDetector: Send + Sync + 'static {
    /// Stable name (used for unregistering, logs and statistics).
    fn name(&self) -> &str;
    /// Synchronous and possibly CPU-heavy: the pipeline calls it on a blocking thread.
    fn process(&self, batch: &IngestedBatch) -> Vec<Detection>;
}

/// Registry of external detectors (interior mutability; cheap snapshots).
#[derive(Default)]
pub struct ExternalDetectors {
    list: RwLock<Vec<Arc<dyn ExternalDetector>>>,
}

impl std::fmt::Debug for ExternalDetectors {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.names()).finish()
    }
}

impl ExternalDetectors {
    /// Register `d`. A detector with the same name is replaced.
    pub fn register(&self, d: Arc<dyn ExternalDetector>) {
        if let Ok(mut l) = self.list.write() {
            let name = d.name().to_string();
            l.retain(|x| x.name() != name);
            l.push(d);
        }
    }

    /// Remove the detector called `name` (no-op when absent).
    pub fn unregister(&self, name: &str) {
        if let Ok(mut l) = self.list.write() {
            l.retain(|x| x.name() != name);
        }
    }

    /// Names of the registered detectors.
    pub fn names(&self) -> Vec<String> {
        self.list.read().map(|l| l.iter().map(|d| d.name().to_string()).collect()).unwrap_or_default()
    }

    /// Snapshot of the registered detectors.
    pub fn snapshot(&self) -> Vec<Arc<dyn ExternalDetector>> {
        self.list.read().map(|l| l.clone()).unwrap_or_default()
    }

    pub fn is_empty(&self) -> bool {
        self.list.read().map(|l| l.is_empty()).unwrap_or(true)
    }
}

/// Get-or-create the registry in `state.ext`.
pub fn external_detectors(state: &AppState) -> Arc<ExternalDetectors> {
    static INIT: std::sync::Mutex<()> = std::sync::Mutex::new(());
    if let Some(r) = state.ext.get::<ExternalDetectors>() {
        return r;
    }
    // serialize creation so two callers never install two registries
    let _g = INIT.lock();
    if let Some(r) = state.ext.get::<ExternalDetectors>() {
        return r;
    }
    let r = Arc::new(ExternalDetectors::default());
    state.ext.insert(r.clone());
    r
}

/// Run every registered detector on `batch` (call from a blocking thread).
/// Returns `(detector name, detections)`; panicking detectors are skipped.
pub fn run_all(reg: &ExternalDetectors, batch: &IngestedBatch) -> Vec<(String, Vec<Detection>)> {
    let mut out = Vec::new();
    for d in reg.snapshot() {
        let name = d.name().to_string();
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| d.process(batch))) {
            Ok(v) => out.push((name, v)),
            Err(_) => tracing::error!(detector = %name, "external detector panicked; batch skipped for it"),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    struct D(&'static str, usize);
    impl ExternalDetector for D {
        fn name(&self) -> &str {
            self.0
        }
        fn process(&self, _b: &IngestedBatch) -> Vec<Detection> {
            if self.1 == usize::MAX {
                panic!("boom");
            }
            Vec::new()
        }
    }

    #[test]
    fn register_replace_unregister_and_panic_isolation() {
        let r = ExternalDetectors::default();
        r.register(Arc::new(D("a", 0)));
        r.register(Arc::new(D("b", usize::MAX)));
        r.register(Arc::new(D("a", 1)));
        assert_eq!(r.names(), vec!["b".to_string(), "a".to_string()]);
        let b = IngestedBatch { agent_id: uuid::Uuid::nil(), system_id: uuid::Uuid::nil(), events: vec![] };
        let res = run_all(&r, &b);
        assert_eq!(res.len(), 1, "panicking detector skipped");
        r.unregister("b");
        assert_eq!(r.names(), vec!["a".to_string()]);
        assert!(!r.is_empty());
    }
}
