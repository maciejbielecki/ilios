//! `linux.syslog` — classic syslog files (RFC 3164 / RFC 3339 / RFC 5424).

use std::collections::{HashSet, VecDeque};
use std::path::PathBuf;

use async_trait::async_trait;
use ilios_core::{Capability, Collector, CollectorContext, CollectorError, EventCollector, HealthState, ModuleManifest, ProbeEnv};
use serde::Deserialize;
use serde_json::json;

use crate::messages::{Domain, domain, normalize};
use crate::record::LogRecord;
use crate::sources::{journal_present, tail_files};
use crate::util::{fnv1a64, manifest, parse_settings, readable};

pub const ID: &str = "linux.syslog";

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Config {
    pub files: Vec<String>,
    /// `standby` (default): do nothing while a systemd journal exists, because
    /// `linux.journald` is authoritative and rsyslog files are copies of the
    /// journal. `read`: read the files anyway (records may then be emitted
    /// by both modules).
    pub when_journal_present: String,
    /// Domains owned by other modules.
    pub exclude_domains: Vec<String>,
    pub start_at_end: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            files: DEFAULT_FILES.iter().map(|s| s.to_string()).collect(),
            when_journal_present: "standby".into(),
            exclude_domains: vec!["auth".into(), "cron".into(), "kernel".into()],
            start_at_end: true,
        }
    }
}

const DEFAULT_FILES: &[&str] = &["/var/log/syslog", "/var/log/messages", "/var/log/auth.log", "/var/log/secure", "/var/log/kern.log"];

/// Drops records seen in another file within the window (rsyslog writes
/// some facilities to several files, e.g. kernel → syslog and kern.log).
#[derive(Debug, Default)]
pub struct Deduper {
    seen: HashSet<u64>,
    order: VecDeque<u64>,
}

impl Deduper {
    const CAP: usize = 8192;

    /// True when the record is new.
    pub fn insert(&mut self, rec: &LogRecord) -> bool {
        let key = format!("{}|{}|{}|{}", rec.ts.map(|t| t.timestamp_micros()).unwrap_or(0), rec.ident, rec.pid.unwrap_or(0), rec.message);
        let h = fnv1a64(key.as_bytes());
        if !self.seen.insert(h) {
            return false;
        }
        self.order.push_back(h);
        if self.order.len() > Self::CAP
            && let Some(old) = self.order.pop_front()
        {
            self.seen.remove(&old);
        }
        true
    }
}

pub struct Syslog;

#[async_trait]
impl Collector for Syslog {
    fn manifest(&self) -> ModuleManifest {
        let mut m = manifest(
            ID,
            "syslog files",
            "Tails classic syslog files (/var/log/syslog, messages, auth.log, secure, kern.log) with rotation-aware \
             persisted offsets. Fallback for hosts without a systemd journal.",
        );
        m.config_schema = json!({
            "type": "object",
            "properties": {
                "files": {"type": "array", "items": {"type": "string"}, "default": DEFAULT_FILES},
                "when_journal_present": {"type": "string", "enum": ["standby", "read"], "default": "standby"},
                "exclude_domains": {"type": "array", "items": {"type": "string", "enum": ["auth", "cron", "kernel"]}},
                "start_at_end": {"type": "boolean", "default": true}
            },
            "additionalProperties": false
        });
        m.default_settings = json!({
            "files": DEFAULT_FILES, "when_journal_present": "standby",
            "exclude_domains": ["auth", "cron", "kernel"], "start_at_end": true
        });
        m.enabled_by_default = true;
        m.capabilities = vec!["log.syslog_files".into(), "log.normalization".into()];
        m.permissions = vec!["group:adm or root (read /var/log)".into()];
        m.docs = DOCS.into();
        m
    }

    async fn probe(&self, env: &ProbeEnv) -> Vec<Capability> {
        let cfg: Config = parse_settings(&env.settings).unwrap_or_default();
        if journal_present() && cfg.when_journal_present != "read" {
            let d = "standby: a systemd journal is present and linux.journald is authoritative for these records \
                     (set when_journal_present=read to tail the files anyway)";
            return vec![
                Capability::limited("log.syslog_files", "syslog-file", d),
                Capability::limited("log.normalization", "syslog-file", d),
            ];
        }
        let existing: Vec<&String> = cfg.files.iter().filter(|f| std::path::Path::new(f).exists()).collect();
        if existing.is_empty() {
            let d = format!("none of {:?} exists", cfg.files);
            return vec![Capability::unavailable("log.syslog_files", d.clone()), Capability::unavailable("log.normalization", d)];
        }
        let unreadable: Vec<&String> = existing.iter().copied().filter(|f| !readable(std::path::Path::new(f))).collect();
        let c = if unreadable.is_empty() {
            Capability::supported("log.syslog_files", "syslog-file")
        } else if unreadable.len() == existing.len() {
            Capability::unavailable("log.syslog_files", format!("cannot read {unreadable:?} (needs root or group adm)")).privileged()
        } else {
            Capability::limited("log.syslog_files", "syslog-file", format!("cannot read {unreadable:?}")).privileged()
        };
        vec![c, Capability::supported("log.normalization", "syslog-file")]
    }

    async fn run(&self, ctx: CollectorContext) -> Result<(), CollectorError> {
        let cfg: Config = parse_settings(&ctx.settings)?;
        if !matches!(cfg.when_journal_present.as_str(), "standby" | "read") {
            return Err(CollectorError::Config("when_journal_present must be standby or read".into()));
        }
        if journal_present() && cfg.when_journal_present == "standby" {
            ctx.health.set(HealthState::Healthy, "standby: systemd journal present, linux.journald is authoritative");
            ctx.cancel.cancelled().await;
            return Ok(());
        }
        let excluded: Vec<Domain> = cfg.exclude_domains.iter().filter_map(|d| Domain::parse(d)).collect();
        let files: Vec<PathBuf> = cfg.files.iter().map(PathBuf::from).collect();
        let privacy = ctx.privacy.clone();
        let mut dedup = Deduper::default();
        tail_files(&ctx, &files, "syslog-files.json", cfg.start_at_end, move |rec| {
            if excluded.contains(&domain(rec)) || !dedup.insert(rec) {
                return Vec::new();
            }
            vec![normalize(rec, ID, &privacy)]
        })
        .await
    }
}

impl EventCollector for Syslog {
    fn sources(&self) -> Vec<String> {
        Config::default().files.into_iter().filter(|f| std::path::Path::new(f).exists()).map(|f| format!("file:{f}")).collect()
    }
}

const DOCS: &str = r#"# linux.syslog

Tails classic syslog files with rotation awareness (inode change → the old
file is drained, then the new one is read from the start; copytruncate is
detected; a rotation that happened while the agent was down is recovered from
`<file>.1`). Offsets are persisted, so records are not lost or repeated across
restarts; after a crash the last lines can be reported twice. Lines in RFC 3164 (`Dec 17 14:02:52 host tag[pid]: msg`, with or
without `<PRI>`), rsyslog's RFC 3339 format and RFC 5424 are parsed and run
through the same normalizers as `linux.journald`.

## Authority / no duplicates
* With a systemd journal present the module stays in **standby** by default:
  rsyslog's files are copies of journal records, and `linux.journald` is
  authoritative. Set `when_journal_present: read` to tail them anyway (then
  records appear twice unless journald is disabled).
* Records of the `auth`, `cron` and `kernel` domains are always left to
  `linux.auth`, `linux.cron` and `linux.kernel` (which have their own file
  fallbacks).
* The same record written to two files (e.g. kernel messages in `syslog` and
  `kern.log`) is emitted once (in-memory de-duplication window of 8192 records).

Without `<PRI>` (the default rsyslog file format) the priority is unknown and
severity defaults to `info` unless a normalizer assigns one."#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dedup_window() {
        let mut d = Deduper::default();
        let r = LogRecord { ident: "kernel".into(), message: "x".into(), ..Default::default() };
        assert!(d.insert(&r));
        assert!(!d.insert(&r));
        for i in 0..(Deduper::CAP + 1) {
            d.insert(&LogRecord { message: format!("m{i}"), ..Default::default() });
        }
        assert!(d.insert(&r), "evicted after the window");
    }
}
