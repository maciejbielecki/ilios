//! `status.json`: a snapshot the running agent writes every few seconds so
//! that `ilios-agent status` (a separate process) can report on it.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use ilios_core::ModuleHealth;
use serde::{Deserialize, Serialize};

use crate::buffer::BufferStats;

pub const STATUS_FILE: &str = "status.json";

/// Snapshot of a running agent.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StatusSnapshot {
    /// False in the final snapshot written on shutdown.
    #[serde(default)]
    pub running: bool,
    pub pid: u32,
    pub version: String,
    pub started_at: Option<DateTime<Utc>>,
    pub updated_at: Option<DateTime<Utc>>,
    pub privilege_mode: String,
    pub privilege_separated: bool,
    pub enrolled: bool,
    pub server_url: Option<String>,
    pub connected: bool,
    pub last_contact: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
    pub applied_config_version: i64,
    pub sent_events: u64,
    pub rejected_events: u64,
    pub clock_skew_ms: Option<i64>,
    pub update_status: Option<String>,
    pub cpu_pct: f32,
    pub rss_bytes: u64,
    pub buffer: BufferStats,
    pub helper_connected: Option<bool>,
    pub modules: BTreeMap<String, ModuleHealth>,
}

impl StatusSnapshot {
    pub fn write(&self, state_dir: &Path) -> Result<()> {
        crate::fsutil::write_atomic(&state_dir.join(STATUS_FILE), &serde_json::to_vec_pretty(self)?)
    }

    pub fn read(state_dir: &Path) -> Result<StatusSnapshot> {
        let p = state_dir.join(STATUS_FILE);
        let t = std::fs::read_to_string(&p).with_context(|| format!("cannot read {}", p.display()))?;
        serde_json::from_str(&t).with_context(|| format!("{} is corrupt", p.display()))
    }

    /// Whether the snapshot is recent enough to consider the agent running.
    pub fn is_fresh(&self, now: DateTime<Utc>) -> bool {
        self.running && self.updated_at.is_some_and(|t| (now - t).num_seconds() < 60)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let d = tempfile::tempdir().unwrap();
        let s = StatusSnapshot { running: true, pid: 7, updated_at: Some(Utc::now()), ..Default::default() };
        s.write(d.path()).unwrap();
        let r = StatusSnapshot::read(d.path()).unwrap();
        assert_eq!(r, s);
        assert!(r.is_fresh(Utc::now()));
        assert!(!r.is_fresh(Utc::now() + chrono::Duration::minutes(5)));
    }
}
