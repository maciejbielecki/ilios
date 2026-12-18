//! `linux.auth` — SSH, sudo, su, login and PAM authentication activity.

use std::path::PathBuf;

use async_trait::async_trait;
use ilios_core::{AuthenticationMonitor, Capability, Collector, CollectorContext, CollectorError, EventCategory, ModuleManifest, ProbeEnv};
use serde::Deserialize;
use serde_json::json;

use crate::messages::{AUTH_IDENTS, Domain, domain, normalize};
use crate::sources::{JournalSpec, follow_journal, journal_fully_readable, journalctl, tail_files};
use crate::util::{manifest, parse_settings, readable};

pub const ID: &str = "linux.auth";

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Config {
    /// `auto` (journal when present, else files), `journald` or `files`.
    pub source: String,
    /// Fallback log files.
    pub files: Vec<String>,
    /// Emit only typed authentication/account events; drop the remaining
    /// (generic) records of the auth identifiers.
    pub only_auth_events: bool,
    /// Start reading files at their end when no saved offset exists.
    pub start_at_end: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            source: "auto".into(),
            files: vec!["/var/log/auth.log".into(), "/var/log/secure".into()],
            only_auth_events: false,
            start_at_end: true,
        }
    }
}

/// Which source `auto` resolves to.
#[derive(Debug, Clone, PartialEq)]
pub enum Source {
    Journal,
    Files(Vec<PathBuf>),
}

pub fn resolve_source(cfg: &Config) -> Result<Source, String> {
    let files: Vec<PathBuf> = cfg.files.iter().map(PathBuf::from).filter(|p| p.exists()).collect();
    match cfg.source.as_str() {
        "journald" => journalctl().map(|_| Source::Journal),
        "files" => {
            if files.is_empty() {
                Err(format!("none of {:?} exists", cfg.files))
            } else {
                Ok(Source::Files(files))
            }
        }
        "auto" => match journalctl() {
            Ok(_) => Ok(Source::Journal),
            Err(je) if !files.is_empty() => {
                tracing::debug!("journal unavailable ({je}); using auth log files");
                Ok(Source::Files(files))
            }
            Err(je) => Err(format!("{je}; and none of {:?} exists", cfg.files)),
        },
        other => Err(format!("unknown source {other:?}")),
    }
}

pub struct Auth;

#[async_trait]
impl Collector for Auth {
    fn manifest(&self) -> ModuleManifest {
        let mut m = manifest(
            ID,
            "Authentication (SSH, sudo, su, login, PAM)",
            "SSH logins and failures, sudo and su use, console logins and PAM sessions, from the journal or \
             /var/log/auth.log and /var/log/secure.",
        );
        m.config_schema = json!({
            "type": "object",
            "properties": {
                "source": {"type": "string", "enum": ["auto", "journald", "files"], "default": "auto"},
                "files": {"type": "array", "items": {"type": "string"}, "default": ["/var/log/auth.log", "/var/log/secure"]},
                "only_auth_events": {"type": "boolean", "default": false,
                    "description": "Drop records of sshd/sudo/su/login that are not authentication events"},
                "start_at_end": {"type": "boolean", "default": true}
            },
            "additionalProperties": false
        });
        m.default_settings = json!({
            "source": "auto", "files": ["/var/log/auth.log", "/var/log/secure"], "only_auth_events": false, "start_at_end": true
        });
        m.enabled_by_default = true;
        m.capabilities = vec![
            "auth.ssh".into(),
            "auth.sudo".into(),
            "auth.su".into(),
            "auth.login".into(),
            "auth.pam_session".into(),
            "auth.btmp_wtmp".into(),
        ];
        m.permissions = vec!["group:systemd-journal or adm, or root".into(), "read:/var/log/auth.log".into()];
        m.docs = DOCS.into();
        m
    }

    async fn probe(&self, env: &ProbeEnv) -> Vec<Capability> {
        let cfg: Config = parse_settings(&env.settings).unwrap_or_default();
        let ids = ["auth.ssh", "auth.sudo", "auth.su", "auth.login", "auth.pam_session"];
        let mut caps: Vec<Capability> = match resolve_source(&cfg) {
            Err(e) => ids.iter().map(|i| Capability::unavailable(*i, e.clone())).collect(),
            Ok(Source::Journal) if journal_fully_readable() => ids.iter().map(|i| Capability::supported(*i, "journald")).collect(),
            Ok(Source::Journal) => ids
                .iter()
                .map(|i| {
                    Capability::limited(*i, "journald", "system journal not readable (needs root or systemd-journal group)").privileged()
                })
                .collect(),
            Ok(Source::Files(f)) => {
                let unreadable: Vec<String> = f.iter().filter(|p| !readable(p)).map(|p| p.display().to_string()).collect();
                if unreadable.is_empty() {
                    ids.iter().map(|i| Capability::supported(*i, "syslog-file")).collect()
                } else {
                    ids.iter().map(|i| Capability::unavailable(*i, format!("cannot read {}", unreadable.join(", "))).privileged()).collect()
                }
            }
        };
        caps.push(Capability::not_implemented(
            "auth.btmp_wtmp",
            "binary /var/log/btmp and /var/log/wtmp records are not parsed; failed console/SSH logins are taken from the log records instead",
        ));
        caps
    }

    async fn run(&self, ctx: CollectorContext) -> Result<(), CollectorError> {
        let cfg: Config = parse_settings(&ctx.settings)?;
        let source = resolve_source(&cfg).map_err(CollectorError::Unavailable)?;
        let privacy = ctx.privacy.clone();
        let only_auth = cfg.only_auth_events;
        let handler = move |rec: &crate::record::LogRecord| {
            if domain(rec) != Domain::Auth {
                return Vec::new();
            }
            let ev = normalize(rec, ID, &privacy);
            if only_auth && !matches!(ev.category, EventCategory::Authentication | EventCategory::Account) {
                return Vec::new();
            }
            vec![ev]
        };
        match source {
            Source::Journal => {
                let spec = JournalSpec {
                    cursor_name: "auth.cursor".into(),
                    matches: AUTH_IDENTS.iter().map(|i| format!("SYSLOG_IDENTIFIER={i}")).collect(),
                    priority: None,
                    replay_current_boot: false,
                };
                follow_journal(&ctx, &spec, handler).await
            }
            Source::Files(files) => tail_files(&ctx, &files, "auth-files.json", cfg.start_at_end, handler).await,
        }
    }
}

impl AuthenticationMonitor for Auth {
    fn sources(&self) -> Vec<String> {
        match resolve_source(&Config::default()) {
            Ok(Source::Journal) => AUTH_IDENTS.iter().map(|i| format!("journald:{i}")).collect(),
            Ok(Source::Files(f)) => f.iter().map(|p| format!("file:{}", p.display())).collect(),
            Err(_) => Vec::new(),
        }
    }
}

const DOCS: &str = r#"# linux.auth

Authentication activity from the systemd journal (identifiers `sshd`,
`sshd-session`, `sshd-auth`, `sudo`, `su`, `login`, `unix_chkpwd`) or, when no
journal exists, from `/var/log/auth.log` / `/var/log/secure` (rotation-aware,
persisted offsets). This module is authoritative for those records;
`linux.journald` and `linux.syslog` skip them by default.

| Record | Event |
|--------|-------|
| sshd `Accepted <method> for <user> from <ip> port <p>` | `login_success` (method, key fingerprint) |
| sshd `Failed <method> for [invalid user] …`, `Invalid user …`, max attempts, `PAM n more authentication failures` | `login_failed` (`fields.invalid_user`, tag `too_many_failures`) |
| sshd `Disconnected from user …` | `logout` |
| sshd pre-auth closes / `Received disconnect` | `disconnect` (`fields.preauth`) |
| sudo `user : TTY=… ; PWD=… ; USER=… ; COMMAND=…` | `sudo` (target user, command, tty, cwd) |
| sudo `incorrect password attempts`, `user NOT in sudoers`, `command not allowed` | `sudo` with `outcome=failure` (NOT in sudoers = high) |
| su `(to root) alice on pts/0` / `FAILED SU` | `privilege_escalation` (to root) or `login_success`/`login_failed` |
| login `ROOT LOGIN ON`, `LOGIN ON … BY`, `FAILED LOGIN` | `login_success` / `login_failed` |
| `pam_*(svc:session): session opened/closed` | `session_open` / `session_close` |
| `pam_*(svc:auth): authentication failure` | `auth_failure` (PAM layer; the application-level record is the `login_failed`) |

All events carry `auth.user`, `auth.service`, `auth.method`, `auth.src_ip`,
`auth.src_port`, `auth.reason`, `auth.target_user`, `auth.command` where the
record provides them. sudo commands follow the `collect_cmdline` privacy switch.

`/var/log/btmp` and `/var/log/wtmp` are not parsed (`auth.btmp_wtmp` is
`not_implemented`)."#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_resolution() {
        let c = Config { source: "files".into(), files: vec!["/nonexistent/auth.log".into()], ..Default::default() };
        assert!(resolve_source(&c).is_err());
        let c = Config { source: "bogus".into(), ..Default::default() };
        assert!(resolve_source(&c).is_err());
        let c = Config { source: "files".into(), files: vec!["/etc/hostname".into()], ..Default::default() };
        assert_eq!(resolve_source(&c).unwrap(), Source::Files(vec![PathBuf::from("/etc/hostname")]));
    }
}
