//! `linux.journald` — follows the systemd journal through `journalctl`.

use async_trait::async_trait;
use ilios_core::{Capability, Collector, CollectorContext, CollectorError, EventCollector, ModuleManifest, ProbeEnv};
use serde::Deserialize;
use serde_json::json;

use crate::messages::{Domain, domain, normalize};
use crate::sources::{JournalSpec, follow_journal, journal_fully_readable, journalctl};
use crate::util::{manifest, parse_settings};

pub const ID: &str = "linux.journald";

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Only records of these systemd units (`_SYSTEMD_UNIT`). Empty = all.
    pub units: Vec<String>,
    /// Only records with these syslog identifiers. Empty = all. Combined with
    /// `units` as an OR.
    pub identifiers: Vec<String>,
    /// Drop records with these identifiers.
    pub exclude_identifiers: Vec<String>,
    /// Highest (least important) syslog priority to collect, 0..7.
    pub max_priority: u8,
    /// Domains owned by other modules (see crate docs): `auth`, `cron`, `kernel`.
    pub exclude_domains: Vec<String>,
    /// Without a saved cursor, replay the current boot instead of starting at the end.
    pub replay_current_boot: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            units: Vec::new(),
            identifiers: Vec::new(),
            exclude_identifiers: Vec::new(),
            max_priority: 6,
            exclude_domains: vec!["auth".into(), "cron".into(), "kernel".into()],
            replay_current_boot: false,
        }
    }
}

/// Reject values that could be interpreted as journalctl options or match syntax.
pub fn valid_match_value(v: &str) -> bool {
    !v.is_empty() && !v.starts_with('-') && v.len() <= 256 && v.chars().all(|c| c.is_ascii_alphanumeric() || "@._:-\\".contains(c))
}

impl Config {
    pub fn validate(&self) -> Result<(), CollectorError> {
        if self.max_priority > 7 {
            return Err(CollectorError::Config("max_priority must be 0..7".into()));
        }
        for v in self.units.iter().chain(&self.identifiers) {
            if !valid_match_value(v) {
                return Err(CollectorError::Config(format!("invalid unit/identifier {v:?}")));
            }
        }
        for d in &self.exclude_domains {
            if Domain::parse(d).is_none() {
                return Err(CollectorError::Config(format!("unknown domain {d:?}")));
            }
        }
        Ok(())
    }

    fn spec(&self) -> JournalSpec {
        let mut matches = Vec::new();
        for u in &self.units {
            matches.push(format!("_SYSTEMD_UNIT={u}"));
        }
        if !self.units.is_empty() && !self.identifiers.is_empty() {
            matches.push("+".into());
        }
        for i in &self.identifiers {
            matches.push(format!("SYSLOG_IDENTIFIER={i}"));
        }
        JournalSpec {
            cursor_name: "journald.cursor".into(),
            matches,
            priority: Some(format!("0..{}", self.max_priority)),
            replay_current_boot: self.replay_current_boot,
        }
    }
}

pub struct Journald;

#[async_trait]
impl Collector for Journald {
    fn manifest(&self) -> ModuleManifest {
        let mut m = manifest(
            ID,
            "systemd journal",
            "Follows the systemd journal (journalctl JSON, persisted cursor) and normalizes service lifecycle, \
             package, polkit, logind, account-management and generic log records.",
        );
        m.config_schema = json!({
            "type": "object",
            "properties": {
                "units": {"type": "array", "items": {"type": "string"}, "description": "Only these systemd units (empty = all)"},
                "identifiers": {"type": "array", "items": {"type": "string"}, "description": "Only these syslog identifiers (empty = all); OR-ed with units"},
                "exclude_identifiers": {"type": "array", "items": {"type": "string"}},
                "max_priority": {"type": "integer", "minimum": 0, "maximum": 7, "default": 6, "description": "0=emerg … 7=debug"},
                "exclude_domains": {"type": "array", "items": {"type": "string", "enum": ["auth", "cron", "kernel"]},
                    "description": "Record domains owned by linux.auth / linux.cron / linux.kernel"},
                "replay_current_boot": {"type": "boolean", "default": false}
            },
            "additionalProperties": false
        });
        m.default_settings = json!({
            "units": [], "identifiers": [], "exclude_identifiers": [], "max_priority": 6,
            "exclude_domains": ["auth", "cron", "kernel"], "replay_current_boot": false
        });
        m.enabled_by_default = true;
        m.capabilities = vec!["log.journald".into(), "log.normalization".into(), "service.lifecycle_log".into()];
        m.permissions = vec!["group:systemd-journal or root".into(), "exec:journalctl".into()];
        m.docs = DOCS.into();
        m
    }

    async fn probe(&self, _env: &ProbeEnv) -> Vec<Capability> {
        match journalctl() {
            Err(e) => vec![
                Capability::unavailable("log.journald", e.clone()),
                Capability::unavailable("log.normalization", e.clone()),
                Capability::unavailable("service.lifecycle_log", e),
            ],
            Ok(_) => {
                let read = if journal_fully_readable() {
                    Capability::supported("log.journald", "journalctl")
                } else {
                    Capability::limited(
                        "log.journald",
                        "journalctl",
                        "not root and not in systemd-journal/adm: only the agent user's own journal is visible",
                    )
                    .privileged()
                };
                vec![
                    read,
                    Capability::supported("log.normalization", "journalctl"),
                    Capability::supported("service.lifecycle_log", "journalctl"),
                ]
            }
        }
    }

    async fn run(&self, ctx: CollectorContext) -> Result<(), CollectorError> {
        let cfg: Config = parse_settings(&ctx.settings)?;
        cfg.validate()?;
        let excluded: Vec<Domain> = cfg.exclude_domains.iter().filter_map(|d| Domain::parse(d)).collect();
        let exclude_ids = cfg.exclude_identifiers.clone();
        let privacy = ctx.privacy.clone();
        follow_journal(&ctx, &cfg.spec(), move |rec| {
            if excluded.contains(&domain(rec)) || exclude_ids.contains(&rec.ident) {
                return Vec::new();
            }
            vec![normalize(rec, ID, &privacy)]
        })
        .await
    }
}

impl EventCollector for Journald {
    fn sources(&self) -> Vec<String> {
        vec!["journald".into()]
    }
}

const DOCS: &str = r#"# linux.journald

Follows the systemd journal by running `journalctl --output=json --follow`
(the agent does not link libsystemd). The journal cursor is persisted in the
module state directory once the events up to it are stored, so a restart
resumes exactly after the last stored record (records read again after a crash
give events with the same ids); `journalctl` is restarted with exponential backoff
(1 s … 60 s) when it exits.

## Normalization
Shared parsers turn records into typed events: systemd unit lifecycle
(`service_start` / `service_stop` / `service_failed`), kernel records
(only if the `kernel` domain is not excluded), cron runs, dnf/yum/zypper/PackageKit
transactions (`inventory`/`package_*`), polkit and pkexec
(`privilege_escalation`), systemd-logind sessions, shadow-utils account tools
(useradd/usermod/userdel/groupadd/groupdel/gpasswd/passwd/chage →
`account` events) and PAM lines. Everything else becomes `category=log`,
`action=log_record` with severity derived from the syslog priority
(0→critical, 1–2→high, 3→medium, 4→low, 5–7→info).

## Record ownership
By default this module skips records owned by other modules so nothing is
emitted twice: `auth` (sshd, sudo, su, login → `linux.auth`), `cron`
(CRON/anacron/atd → `linux.cron`) and `kernel` (`_TRANSPORT=kernel` →
`linux.kernel`). If you disable one of those modules, remove its domain from
`exclude_domains`.

## Privacy
sudo/pkexec/cron command lines follow `collect_cmdline`; the raw JSON entry
is attached only when `collect_raw` is enabled.

## Requirements
root or membership in `systemd-journal`/`adm`; otherwise only the agent user's
own journal is visible (reported as `limited`)."#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_validation_and_spec() {
        let c = Config { units: vec!["ssh.service".into()], identifiers: vec!["nginx".into()], ..Default::default() };
        c.validate().unwrap();
        let s = c.spec();
        assert_eq!(s.matches, vec!["_SYSTEMD_UNIT=ssh.service", "+", "SYSLOG_IDENTIFIER=nginx"]);
        assert_eq!(s.priority.as_deref(), Some("0..6"));
        assert!(Config { units: vec!["--since=1".into()], ..Default::default() }.validate().is_err());
        assert!(Config { identifiers: vec!["a b".into()], ..Default::default() }.validate().is_err());
        assert!(Config { max_priority: 9, ..Default::default() }.validate().is_err());
        assert!(Config { exclude_domains: vec!["x".into()], ..Default::default() }.validate().is_err());
    }
}
