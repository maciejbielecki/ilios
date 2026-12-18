//! Microsoft SQL Server adapter: `ERRORLOG` login failures and key
//! administrative messages. The ERRORLOG is UTF-16 LE; the tailer detects it.

use std::sync::LazyLock;

use ilios_core::Severity;
use regex::Regex;

use super::{DatabaseAdapter, DbAuditRecord, RecordKind};
use crate::logparse::parse_time;

fn re(s: &str) -> Regex {
    #[allow(clippy::unwrap_used)]
    Regex::new(s).unwrap()
}

static LINE: LazyLock<Regex> = LazyLock::new(|| re(r"(?s)^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+)\s+(?P<src>\S+)\s+(?P<msg>.*)$"));
static LOGIN_FAILED: LazyLock<Regex> = LazyLock::new(|| {
    re(r"Login failed for user '(?P<user>[^']*)'\.(?: Reason: (?P<reason>[^\[]*?))?\s*(?:\[CLIENT: (?P<client>[^\]]+)\])?\s*$")
});
static CONFIG: LazyLock<Regex> =
    LazyLock::new(|| re(r"Configuration option '(?P<opt>[^']+)' changed from (?P<from>-?\d+) to (?P<to>-?\d+)"));
static DB_OPTION: LazyLock<Regex> =
    LazyLock::new(|| re(r"Setting database option (?P<opt>.+?) to (?P<val>.+?) for database '(?P<db>[^']+)'"));
static BACKUP: LazyLock<Regex> = LazyLock::new(|| re(r"^(Database backed up|Log was backed up|BACKUP DATABASE successfully processed)"));
static RESTORE: LazyLock<Regex> = LazyLock::new(|| re(r"^(Database was restored|RESTORE DATABASE successfully processed)"));
static DB_NAME: LazyLock<Regex> = LazyLock::new(|| re(r"Database: (?P<db>[^,]+),"));
static DBCC: LazyLock<Regex> = LazyLock::new(|| re(r"^DBCC (?P<cmd>\w+)"));

const DANGEROUS_OPTIONS: &[&str] = &[
    "xp_cmdshell",
    "ole automation procedures",
    "clr enabled",
    "clr strict security",
    "ad hoc distributed queries",
    "external scripts enabled",
    "remote admin connections",
    "cross db ownership chaining",
];

/// SQL Server adapter.
#[derive(Debug, Default)]
pub struct Mssql;

fn admin(cmd: &str, msg: &str, sev: Severity) -> DbAuditRecord {
    DbAuditRecord {
        kind: RecordKind::AdminMessage,
        command: Some(cmd.to_string()),
        reason: Some(msg.to_string()),
        severity_hint: Some(sev),
        ..Default::default()
    }
}

impl DatabaseAdapter for Mssql {
    fn id(&self) -> &'static str {
        "mssql"
    }
    fn name(&self) -> &'static str {
        "SQL Server"
    }
    fn default_log_locations(&self) -> Vec<String> {
        if cfg!(windows) {
            vec!["C:/Program Files/Microsoft SQL Server/MSSQL*/MSSQL/Log/ERRORLOG".into()]
        } else {
            vec!["/var/opt/mssql/log/errorlog".into()]
        }
    }
    fn record_start(&self) -> Regex {
        re(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+")
    }
    fn parse(&self, record: &str) -> Option<DbAuditRecord> {
        let c = LINE.captures(record.trim())?;
        let ts = parse_time(&c["ts"]);
        let src = c["src"].to_string();
        let msg = c["msg"].trim();
        let mut r = if let Some(l) = LOGIN_FAILED.captures(msg) {
            DbAuditRecord {
                kind: RecordKind::LoginFailed,
                user: Some(l["user"].to_string()).filter(|u| !u.is_empty()),
                client: l.name("client").map(|m| m.as_str().trim().to_string()),
                reason: l.name("reason").map(|m| m.as_str().trim().trim_end_matches('.').to_string()).or(Some(msg.to_string())),
                ..Default::default()
            }
        } else if let Some(cf) = CONFIG.captures(msg) {
            let opt = cf["opt"].to_string();
            let enabling = &cf["to"] != "0";
            let dangerous = DANGEROUS_OPTIONS.contains(&opt.to_ascii_lowercase().as_str());
            let mut r = admin("sp_configure", msg, if dangerous && enabling { Severity::High } else { Severity::Low });
            r.object = Some(opt.clone());
            if dangerous && enabling {
                r.tags.push("dangerous_configuration");
                if opt.eq_ignore_ascii_case("xp_cmdshell") {
                    r.tags.push("command_execution");
                }
            }
            r
        } else if let Some(o) = DB_OPTION.captures(msg) {
            let mut r = admin("ALTER DATABASE SET", msg, Severity::Low);
            r.database = Some(o["db"].to_string());
            r.object = Some(o["opt"].to_string());
            r
        } else if BACKUP.is_match(msg) {
            let mut r = admin("BACKUP", msg, Severity::Low);
            r.database = DB_NAME.captures(msg).map(|d| d["db"].trim().to_string());
            r
        } else if RESTORE.is_match(msg) {
            let mut r = admin("RESTORE", msg, Severity::Medium);
            r.database = DB_NAME.captures(msg).map(|d| d["db"].trim().to_string());
            r
        } else if let Some(d) = DBCC.captures(msg) {
            let cmd = format!("DBCC {}", &d["cmd"]);
            let sev = if d["cmd"].eq_ignore_ascii_case("TRACEOFF") { Severity::Medium } else { Severity::Low };
            admin(&cmd, msg, sev)
        } else if msg.starts_with("SQL Server is terminating") || msg.contains("SQL Server is shutting down") {
            admin("server shutdown", msg, Severity::Low)
        } else if msg.starts_with("SQL Server is now ready for client connections") || msg.starts_with("SQL Server is starting") {
            admin("server start", msg, Severity::Info)
        } else if msg.starts_with("Attempting to cycle error log") || msg.starts_with("The error log has been reinitialized") {
            admin("error log cycled", msg, Severity::Medium)
        } else if msg.contains("Audit") && (msg.contains("stopped") || msg.contains("failed") || msg.contains("disabled")) {
            let mut r = admin("audit change", msg, Severity::High);
            r.tags.push("audit_tampering");
            r
        } else if msg.starts_with("Login succeeded for user") {
            DbAuditRecord { kind: RecordKind::LoginSuccess, ..Default::default() }
        } else {
            return None;
        };
        r.ts = ts;
        r.session = Some(src);
        Some(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn samples() {
        let m = Mssql;
        let r = m
            .parse("2026-12-17 10:00:00.12 Logon       Login failed for user 'sa'. Reason: Password did not match that for the login provided. [CLIENT: 203.0.113.50]")
            .unwrap();
        assert_eq!(r.kind, RecordKind::LoginFailed);
        assert_eq!(r.user.as_deref(), Some("sa"));
        assert_eq!(r.client.as_deref(), Some("203.0.113.50"));
        assert_eq!(r.reason.as_deref(), Some("Password did not match that for the login provided"));
        assert!(r.ts.is_some());

        let r = m.parse("2026-12-17 10:00:01.34 Logon       Login failed for user 'CORP\\svc'. Reason: Could not find a login matching the name provided. [CLIENT: <local machine>]").unwrap();
        assert_eq!(r.user.as_deref(), Some("CORP\\svc"));

        let r = m.parse("2026-12-17 10:00:02.00 spid52      Configuration option 'xp_cmdshell' changed from 0 to 1. Run the RECONFIGURE statement to install.").unwrap();
        assert_eq!(r.kind, RecordKind::AdminMessage);
        assert_eq!(r.severity_hint, Some(Severity::High));
        assert!(r.tags.contains(&"command_execution"));
        let r = m.parse("2026-12-17 10:00:03.00 spid52      Configuration option 'show advanced options' changed from 0 to 1. Run the RECONFIGURE statement to install.").unwrap();
        assert_eq!(r.severity_hint, Some(Severity::Low));

        let r = m.parse("2026-12-17 10:00:04.00 Backup      Database backed up. Database: sales, creation date(time): 2026/01/01(10:00:00), pages dumped: 500, first LSN: 1:2:3, last LSN: 1:2:4, number of dump devices: 1, device information: (FILE=1, TYPE=DISK: {'C:\\b\\sales.bak'}).").unwrap();
        assert_eq!(r.command.as_deref(), Some("BACKUP"));
        assert_eq!(r.database.as_deref(), Some("sales"));
        let r = m.parse("2026-12-17 10:00:05.00 spid60      Setting database option SINGLE_USER to ON for database 'sales'.").unwrap();
        assert_eq!(r.database.as_deref(), Some("sales"));
        let r = m.parse("2026-12-17 10:00:06.00 spid61      DBCC TRACEON 3604, server process ID (SPID) 61.").unwrap();
        assert_eq!(r.command.as_deref(), Some("DBCC TRACEON"));
        assert!(m.parse("2026-12-17 10:00:07.00 spid62      Attempting to cycle error log. This is an informational message only; no user action is required.").is_some());
        assert_eq!(
            m.parse("2026-12-17 10:00:08.00 Logon       Login succeeded for user 'app'. Connection made using SQL Server authentication.")
                .unwrap()
                .kind,
            RecordKind::LoginSuccess
        );
        assert!(m.parse("2026-12-17 10:00:09.00 Logon       Error: 18456, Severity: 14, State: 8.").is_none());
        assert!(m.parse("2026-12-17 10:00:10.00 Server      Microsoft SQL Server 2022 (RTM) - 16.0.1000.6 (X64)").is_none());
    }
}
