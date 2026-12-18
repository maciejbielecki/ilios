//! MySQL / MariaDB adapter: general query log, MySQL Enterprise audit JSON,
//! Percona audit JSON, MariaDB `server_audit` CSV and error-log
//! authentication failures.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

use ilios_core::Severity;
use regex::Regex;

use super::{DatabaseAdapter, DbAuditRecord, RecordKind, non_empty, split_csv};
use crate::logparse::parse_time;

fn re(s: &str) -> Regex {
    #[allow(clippy::unwrap_used)]
    Regex::new(s).unwrap()
}

static GENERAL: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?s)^(?:(?P<ts>\d{4}-\d{2}-\d{2}T\S+|\d{6} [ \d]\d:\d{2}:\d{2})?\s+)?(?P<id>\d+) (?P<cmd>Connect|Query|Quit|Init DB|Execute|Prepare|Close stmt|Field List|Change user|Statistics|Shutdown|Kill|Binlog Dump|Reset stmt|Set option|Refresh)\t?(?P<arg>.*)$",
    )
});
static CONNECT_ARG: LazyLock<Regex> =
    LazyLock::new(|| re(r"^(?P<user>[^@\s]*)@(?P<host>\S+)(?: as anonymous)?(?: on (?P<db>\S*))?(?: using (?P<via>.+))?$"));
static ACCESS_DENIED: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"Access denied for user '(?P<user>[^']*)'@'(?P<host>[^']*)'(?: \(using password: (?P<pw>YES|NO)\))?(?: to database '(?P<db>[^']*)')?",
    )
});
static ERRLOG: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\s+(?P<thread>\d+)?\s*\[(?P<level>\w+)\](?: \[(?P<code>MY-\d+)\])?(?: \[(?P<sub>\w+)\])? (?P<msg>.*)$",
    )
});
static MARIADB_AUDIT: LazyLock<Regex> = LazyLock::new(|| re(r"^\d{8} \d{2}:\d{2}:\d{2},"));

/// (user, host, database) of a connection id.
type Session = (Option<String>, Option<String>, Option<String>);

/// MySQL / MariaDB adapter. Keeps a bounded connection-id → (user, host, db)
/// map so general-log statements can be attributed.
#[derive(Debug, Default)]
pub struct Mysql {
    sessions: Mutex<HashMap<String, Session>>,
}

impl Mysql {
    fn remember(&self, id: &str, user: Option<String>, host: Option<String>, db: Option<String>) {
        let mut m = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if m.len() > 10_000 {
            m.clear();
        }
        m.insert(id.to_string(), (user, host, db));
    }

    fn lookup(&self, id: &str) -> Option<Session> {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner()).get(id).cloned()
    }

    fn forget(&self, id: &str) {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner()).remove(id);
    }

    fn general(&self, c: regex::Captures<'_>) -> Option<DbAuditRecord> {
        let id = c.name("id")?.as_str().to_string();
        let cmd = c.name("cmd")?.as_str();
        let arg = c.name("arg").map(|m| m.as_str().trim()).unwrap_or("");
        let mut r =
            DbAuditRecord { ts: c.name("ts").and_then(|m| parse_time(m.as_str())), session: Some(id.clone()), ..Default::default() };
        if let Some((u, h, d)) = self.lookup(&id) {
            r.user = u;
            r.client = h;
            r.database = d;
        }
        match cmd {
            "Connect" => {
                if let Some(a) = ACCESS_DENIED.captures(arg) {
                    r.kind = RecordKind::LoginFailed;
                    r.user = Some(a["user"].to_string());
                    r.client = Some(a["host"].to_string());
                    r.reason = Some(arg.to_string());
                } else if let Some(a) = CONNECT_ARG.captures(arg) {
                    let user = non_empty(a.name("user").map(|m| m.as_str()));
                    let host = non_empty(a.name("host").map(|m| m.as_str()));
                    let db = non_empty(a.name("db").map(|m| m.as_str()));
                    self.remember(&id, user.clone(), host.clone(), db.clone());
                    r.kind = RecordKind::LoginSuccess;
                    r.user = user;
                    r.client = host;
                    r.database = db;
                } else {
                    r.kind = RecordKind::Connection;
                }
            }
            "Quit" => {
                self.forget(&id);
                r.kind = RecordKind::Connection;
            }
            "Init DB" => {
                let db = non_empty(Some(arg));
                if let Some((u, h, _)) = self.lookup(&id) {
                    self.remember(&id, u, h, db.clone());
                }
                r.database = db;
                r.kind = RecordKind::Other;
            }
            "Query" | "Execute" => {
                r.kind = RecordKind::Statement;
                r.statement = Some(arg.to_string());
            }
            "Shutdown" | "Kill" | "Refresh" => {
                r.kind = RecordKind::AdminMessage;
                r.command = Some(cmd.to_uppercase());
                r.statement = non_empty(Some(arg));
                r.severity_hint = Some(if cmd == "Shutdown" { Severity::High } else { Severity::Low });
            }
            _ => r.kind = RecordKind::Other,
        }
        Some(r)
    }

    fn enterprise_json(&self, v: &serde_json::Value) -> Option<DbAuditRecord> {
        let class = v.get("class")?.as_str()?;
        let s = |p: &str| v.pointer(p).and_then(|x| x.as_str()).map(str::to_string);
        let mut r = DbAuditRecord {
            ts: s("/timestamp").and_then(|t| parse_time(&t)),
            user: s("/login/user").or_else(|| s("/account/user")).filter(|u| !u.is_empty()),
            client: s("/login/ip").filter(|x| !x.is_empty()).or_else(|| s("/account/host")),
            session: v.get("connection_id").map(|x| x.to_string()),
            ..Default::default()
        };
        match class {
            "connection" => {
                let status = v.pointer("/connection_data/status").and_then(|x| x.as_i64()).unwrap_or(0);
                r.database = s("/connection_data/db").filter(|d| !d.is_empty());
                let ev = s("/event").unwrap_or_default();
                if ev == "connect" && status != 0 {
                    r.kind = RecordKind::LoginFailed;
                    r.reason = Some(format!("error {status}"));
                } else {
                    r.kind = RecordKind::LoginSuccess;
                }
            }
            "general" | "table_access" | "query" => {
                let q = s("/general_data/query").or_else(|| s("/table_access_data/query")).or_else(|| s("/query_data/query"));
                let q = q?;
                r.kind = RecordKind::Statement;
                r.statement = Some(q);
                r.command = s("/general_data/sql_command").or_else(|| s("/table_access_data/sql_command"));
                r.database = s("/table_access_data/db");
                r.object = s("/table_access_data/table");
                let status = v.pointer("/general_data/status").and_then(|x| x.as_i64()).unwrap_or(0);
                if status != 0 {
                    r.reason = Some(format!("error {status}"));
                    if status == 1142 || status == 1044 || status == 1227 {
                        r.kind = RecordKind::PermissionDenied;
                    }
                }
            }
            _ => return None,
        }
        Some(r)
    }

    fn percona_json(&self, a: &serde_json::Value) -> Option<DbAuditRecord> {
        let s = |k: &str| a.get(k).and_then(|x| x.as_str()).map(str::to_string);
        let name = s("name")?;
        let status = a.get("status").and_then(|x| x.as_i64()).unwrap_or(0);
        // "user":"root[root] @ localhost [127.0.0.1]"
        let user = s("priv_user")
            .filter(|u| !u.is_empty())
            .or_else(|| s("user").map(|u| u.split(['[', ' ']).next().unwrap_or("").to_string()).filter(|u| !u.is_empty()));
        let mut r = DbAuditRecord {
            ts: s("timestamp").and_then(|t| parse_time(&t)),
            user,
            client: s("ip").filter(|x| !x.is_empty()).or_else(|| s("host")),
            database: s("db").filter(|x| !x.is_empty()),
            session: s("connection_id"),
            ..Default::default()
        };
        match name.as_str() {
            "Connect" | "Change user" => {
                if status != 0 {
                    r.kind = RecordKind::LoginFailed;
                    r.reason = Some(format!("error {status}"));
                } else {
                    r.kind = RecordKind::LoginSuccess;
                }
            }
            "Query" | "Execute" => {
                r.kind = RecordKind::Statement;
                r.statement = s("sqltext");
                r.command = s("command_class");
                if matches!(status, 1142 | 1044 | 1227) {
                    r.kind = RecordKind::PermissionDenied;
                    r.reason = Some(format!("error {status}"));
                }
            }
            _ => r.kind = RecordKind::Other,
        }
        Some(r)
    }

    fn mariadb_audit(&self, line: &str) -> Option<DbAuditRecord> {
        // ts,serverhost,username,host,connectionid,queryid,operation,database,object,retcode
        let f = split_csv(line, '\'');
        if f.len() < 9 {
            return None;
        }
        let retcode: i64 = f.last().and_then(|x| x.trim().parse().ok()).unwrap_or(0);
        let mut r = DbAuditRecord {
            ts: parse_time(&f[0]),
            user: non_empty(Some(&f[2])),
            client: non_empty(Some(&f[3])),
            session: non_empty(Some(&f[4])),
            database: non_empty(Some(&f[7])),
            ..Default::default()
        };
        match f[6].as_str() {
            "FAILED_CONNECT" => {
                r.kind = RecordKind::LoginFailed;
                r.reason = Some(format!("error {retcode}"));
            }
            "CONNECT" if retcode != 0 => {
                r.kind = RecordKind::LoginFailed;
                r.reason = Some(format!("error {retcode}"));
            }
            "CONNECT" | "DISCONNECT" | "CHANGEUSER" => r.kind = RecordKind::Connection,
            "QUERY" | "QUERY_DDL" | "QUERY_DML" | "QUERY_DCL" | "QUERY_DML_NO_SELECT" => {
                // the object may itself contain commas: re-join the middle part
                let obj = f[8..f.len() - 1].join(",");
                r.kind = if matches!(retcode, 1142 | 1044 | 1227) { RecordKind::PermissionDenied } else { RecordKind::Statement };
                r.statement = Some(obj);
                if retcode != 0 {
                    r.reason = Some(format!("error {retcode}"));
                }
            }
            _ => r.kind = RecordKind::Other,
        }
        Some(r)
    }

    fn error_log(&self, c: regex::Captures<'_>) -> Option<DbAuditRecord> {
        let msg = c.name("msg")?.as_str();
        let ts = c.name("ts").and_then(|m| parse_time(m.as_str()));
        if let Some(a) = ACCESS_DENIED.captures(msg) {
            return Some(DbAuditRecord {
                ts,
                kind: RecordKind::LoginFailed,
                user: Some(a["user"].to_string()),
                client: Some(a["host"].to_string()),
                database: a.name("db").map(|m| m.as_str().to_string()),
                reason: Some(msg.to_string()),
                ..Default::default()
            });
        }
        let admin = |cmd: &str, sev: Severity| DbAuditRecord {
            ts,
            kind: RecordKind::AdminMessage,
            command: Some(cmd.to_string()),
            reason: Some(msg.to_string()),
            severity_hint: Some(sev),
            ..Default::default()
        };
        if msg.contains("ready for connections") {
            return Some(admin("server start", Severity::Info));
        }
        if msg.contains("Normal shutdown") || msg.contains("Shutdown complete") || msg.contains("Received SHUTDOWN") {
            return Some(admin("server shutdown", Severity::Low));
        }
        None
    }
}

impl DatabaseAdapter for Mysql {
    fn id(&self) -> &'static str {
        "mysql"
    }
    fn name(&self) -> &'static str {
        "MySQL/MariaDB"
    }
    fn default_log_locations(&self) -> Vec<String> {
        if cfg!(windows) {
            vec![
                "C:/ProgramData/MySQL/MySQL Server */Data/*.log".into(),
                "C:/ProgramData/MySQL/MySQL Server */Data/*.err".into(),
                "C:/Program Files/MariaDB */data/*.err".into(),
                "C:/Program Files/MariaDB */data/server_audit.log".into(),
            ]
        } else {
            vec![
                "/var/log/mysql/*.log".into(),
                "/var/log/mysql/*.err".into(),
                "/var/log/mariadb/*.log".into(),
                "/var/lib/mysql/audit.log".into(),
                "/var/lib/mysql/server_audit.log".into(),
                "/var/log/mysqld.log".into(),
            ]
        }
    }
    fn record_start(&self) -> Regex {
        re(
            r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}|\d{6} [ \d]\d:\d{2}:\d{2}|\d{8} \d{2}:\d{2}:\d{2},|\s*\{|\s*\[|\s+\d+ (Connect|Query|Quit|Init DB|Execute|Prepare|Close stmt|Field List|Change user|Shutdown|Kill)\b)",
        )
    }
    fn parse(&self, record: &str) -> Option<DbAuditRecord> {
        let t = record.trim();
        if t.starts_with('{') || t.starts_with('[') {
            let body = t.trim_start_matches('[').trim_end_matches(']').trim().trim_end_matches(',').trim_start_matches(',');
            let v: serde_json::Value = serde_json::from_str(body.trim()).ok()?;
            if let Some(a) = v.get("audit_record") {
                return self.percona_json(a);
            }
            return self.enterprise_json(&v);
        }
        if MARIADB_AUDIT.is_match(t) {
            return self.mariadb_audit(t);
        }
        if let Some(c) = ERRLOG.captures(t)
            && let Some(r) = self.error_log(c)
        {
            return Some(r);
        }
        GENERAL.captures(record.trim_end()).and_then(|c| self.general(c))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn samples() {
        let m = Mysql::default();
        let cases: &[(&str, RecordKind, Option<&str>, Option<&str>)] = &[
            ("2026-12-17T10:00:00.123456Z\t   12 Connect\tapp@10.0.0.5 on shop using TCP/IP", RecordKind::LoginSuccess, Some("app"), None),
            (
                "2026-12-17T10:00:01.000000Z\t   12 Query\tGRANT ALL PRIVILEGES ON *.* TO 'x'@'%'",
                RecordKind::Statement,
                Some("app"),
                Some("GRANT ALL PRIVILEGES ON *.* TO 'x'@'%'"),
            ),
            ("\t\t   12 Query\tSELECT 1", RecordKind::Statement, Some("app"), Some("SELECT 1")),
            (
                "161217 10:00:02\t   13 Connect\tAccess denied for user 'root'@'203.0.113.4' (using password: YES)",
                RecordKind::LoginFailed,
                Some("root"),
                None,
            ),
            (
                "2026-12-17T10:00:03.000000Z 8 [Note] [MY-010926] [Server] Access denied for user 'bob'@'10.0.0.6' (using password: YES)",
                RecordKind::LoginFailed,
                Some("bob"),
                None,
            ),
            (
                "2026-12-17 10:00:04 9 [Warning] Access denied for user 'eve'@'localhost' (using password: NO)",
                RecordKind::LoginFailed,
                Some("eve"),
                None,
            ),
            (
                r#"{"timestamp":"2026-12-17 10:00:05","id":0,"class":"connection","event":"connect","connection_id":14,"account":{"user":"mallory","host":"10.0.0.7"},"login":{"user":"mallory","os":"","ip":"10.0.0.7","proxy":""},"connection_data":{"connection_type":"tcp/ip","status":1045,"db":"shop"}},"#,
                RecordKind::LoginFailed,
                Some("mallory"),
                None,
            ),
            (
                "{\n  \"timestamp\": \"2026-12-17 10:00:06\",\n  \"class\": \"general\",\n  \"event\": \"status\",\n  \"connection_id\": 15,\n  \"account\": { \"user\": \"admin\", \"host\": \"localhost\" },\n  \"login\": { \"user\": \"admin\", \"os\": \"\", \"ip\": \"\", \"proxy\": \"\" },\n  \"general_data\": { \"command\": \"Query\", \"sql_command\": \"drop_db\", \"query\": \"DROP DATABASE legacy\", \"status\": 0 }\n},",
                RecordKind::Statement,
                Some("admin"),
                Some("DROP DATABASE legacy"),
            ),
            (
                r#"{"audit_record":{"name":"Query","record":"1_2026-12-17T10:00:07","timestamp":"2026-12-17T10:00:07Z","command_class":"select","connection_id":"16","status":0,"sqltext":"SELECT * FROM mysql.user","user":"root[root] @ localhost []","host":"localhost","os_user":"","ip":"","db":""}}"#,
                RecordKind::Statement,
                Some("root"),
                Some("SELECT * FROM mysql.user"),
            ),
            (
                r#"{"audit_record":{"name":"Connect","record":"2","timestamp":"2026-12-17T10:00:08Z","connection_id":"17","status":1045,"user":"bob","priv_user":"","ip":"198.51.100.2","db":""}}"#,
                RecordKind::LoginFailed,
                Some("bob"),
                None,
            ),
            (
                "20261217 10:00:09,dbhost,alice,10.0.0.5,18,301,QUERY,shop,'CREATE USER \\'x\\'@\\'%\\' IDENTIFIED BY \\'pw\\'',0",
                RecordKind::Statement,
                Some("alice"),
                Some("CREATE USER 'x'@'%' IDENTIFIED BY 'pw'"),
            ),
            ("20261217 10:00:10,dbhost,eve,203.0.113.9,19,0,FAILED_CONNECT,,,1045", RecordKind::LoginFailed, Some("eve"), None),
        ];
        for (line, kind, user, stmt) in cases {
            let r = m.parse(line).unwrap_or_else(|| panic!("unparsed: {line}"));
            assert_eq!(&r.kind, kind, "{line}");
            assert_eq!(r.user.as_deref(), *user, "{line}");
            assert_eq!(r.statement.as_deref(), *stmt, "{line}");
        }
        let r = m.parse("2026-12-17T10:00:11.000000Z 0 [System] [MY-010931] [Server] /usr/sbin/mysqld: ready for connections.").unwrap();
        assert_eq!(r.kind, RecordKind::AdminMessage);
        assert!(m.parse("2026-12-17T10:00:12.000000Z 0 [Note] [MY-000000] [Server] something irrelevant").is_none());
    }
}
