//! ILIOS cross-platform agent collectors (`agent.*` modules).
//!
//! Every module here is an [`ilios_core::Collector`] built only on
//! cross-platform crates (`sysinfo`, `notify`, `reqwest`, std). Native OS
//! sources (event logs, journald, procfs, registry, native file-change
//! streams, software inventory) live in the platform crates.
//!
//! | id | module |
//! |---|---|
//! | `agent.metrics` | [`metrics`] |
//! | `agent.fim` | [`fim`] |
//! | `agent.healthcheck` | [`healthcheck`] |
//! | `agent.logfile` | [`logfile`] |
//! | `agent.database` | [`database`] |
//! | `agent.secrets` | [`secrets`] |
//! | `agent.config_drift` | [`config_drift`] |
//!
//! [`harness`] runs a single collector standalone (used by the tests and
//! `examples/collect.rs`).

pub mod config_drift;
pub mod database;
pub mod fim;
pub mod harness;
pub mod healthcheck;
pub mod logfile;
pub mod logparse;
pub mod metrics;
pub mod protected;
pub mod secrets;
pub mod tail;
pub mod util;
pub mod watch;

use std::sync::Arc;

use ilios_core::Collector;

/// All platform-neutral collectors provided by this crate.
pub fn collectors() -> Vec<Arc<dyn Collector>> {
    vec![
        Arc::new(metrics::MetricsCollector),
        Arc::new(fim::FimCollector),
        Arc::new(healthcheck::HealthcheckCollector),
        Arc::new(logfile::LogfileCollector),
        Arc::new(database::DatabaseCollector),
        Arc::new(secrets::SecretsCollector),
        Arc::new(config_drift::ConfigDriftCollector),
    ]
}

#[cfg(test)]
mod tests {
    #[test]
    fn manifests_are_valid_and_unique() {
        let mut ids = std::collections::BTreeSet::new();
        for c in super::collectors() {
            let m = c.manifest();
            m.validate().unwrap_or_else(|e| panic!("{}: {e}", m.id));
            assert!(ids.insert(m.id.clone()), "duplicate {}", m.id);
            assert!(!m.docs.is_empty() && !m.default_settings.is_null(), "{}", m.id);
        }
        assert_eq!(ids.len(), 7);
    }
}
