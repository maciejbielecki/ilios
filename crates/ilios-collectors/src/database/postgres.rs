//! PostgreSQL adapter: stderr (`log_line_prefix`), csvlog and jsonlog,
//! `log_statement`/`log_min_duration_statement`/`log_connections` output,
//! pgaudit lines and authentication failures.

use std::sync::LazyLock;

use regex::Regex;

use super::{DatabaseAdapter, DbAuditRecord, RecordKind, non_empty, split_csv};
use crate::logparse::parse_time;

fn re(s: &str) -> Regex {
    #[allow(clippy::unwrap_used)]
    Regex::new(s).unwrap()
}

static LEVEL: LazyLock<Regex> =
    LazyLock::new(|| re(r"\b(LOG|ERROR|FATAL|PANIC|WARNING|NOTICE|INFO|DEBUG[1-5]?|STATEMENT|DETAIL|HINT|CONTEXT|LOCATION):  "));
static TS: LazyLock<Regex> =
    LazyLock::new(|| re(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?(?: [A-Z]{2,5}| ?[+-]\d{2}(?::?\d{2})?)?)"));
static PID: LazyLock<Regex> = LazyLock::new(|| re(r"\[(\d+)\]"));
static USER_AT_DB: LazyLock<Regex> = LazyLock::new(|| re(r"(?:^|\s)([\w.\-\[\]]*)@([\w.\-\[\]]*)\s*$"));
static KV: LazyLock<Regex> = LazyLock::new(|| re(r"\b(user|db|app|client|host|session)=([^,\s]*)"));

static DURATION: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?s)^duration: ([\d.]+) ms\s+(?:statement|execute [^:]*|parse [^:]*|bind [^:]*): (.*)$"));
static STATEMENT: LazyLock<Regex> = LazyLock::new(|| re(r"(?s)^(?:statement|execute [^:]*): (.*)$"));
static AUTH_FAIL: LazyLock<Regex> = LazyLock::new(|| {
    re(r#"^(password|Ident|Peer|LDAP|RADIUS|certificate|GSSAPI|SSPI|PAM|SCRAM|md5) authentication failed for user "([^"]*)""#)
});
static NO_HBA: LazyLock<Regex> = LazyLock::new(|| re(r#"^no pg_hba\.conf entry for host "([^"]*)", user "([^"]*)", database "([^"]*)""#));
static NO_ROLE: LazyLock<Regex> = LazyLock::new(|| re(r#"^role "([^"]*)" does not exist"#));
static NO_DB: LazyLock<Regex> = LazyLock::new(|| re(r#"^database "([^"]*)" does not exist"#));
static CONN_AUTH: LazyLock<Regex> = LazyLock::new(|| re(r"^connection authorized: user=(\S+)"));
static CONN_RECV: LazyLock<Regex> = LazyLock::new(|| re(r"^connection received: host=(\S+)"));
static PERM_DENIED: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"^(permission denied for (?:table|relation|schema|database|function|sequence|view|language|large object) (\S+)|must be (?:superuser|owner of .*|a member of .*)|permission denied to .*)",
    )
});

/// PostgreSQL adapter.
#[derive(Debug, Default)]
pub struct Postgres;

/// Context extracted from a log prefix or structured columns.
#[derive(Default)]
struct Base {
    rec: DbAuditRecord,
}

fn interpret(mut base: Base, severity: &str, msg: &str, detail: Option<&str>) -> Option<DbAuditRecord> {
    let r = &mut base.rec;
    let msg = msg.trim_end();
    match severity {
        "LOG" | "INFO" | "NOTICE" => {
            if let Some(rest) = msg.strip_prefix("AUDIT: ") {
                return pgaudit(base.rec, rest);
            }
            if let Some(c) = DURATION.captures(msg) {
                r.duration_ms = c.get(1).and_then(|m| m.as_str().parse().ok());
                r.statement = c.get(2).map(|m| m.as_str().trim().to_string());
                r.kind = RecordKind::Statement;
            } else if let Some(c) = STATEMENT.captures(msg) {
                r.statement = c.get(1).map(|m| m.as_str().trim().to_string());
                r.kind = RecordKind::Statement;
            } else if let Some(c) = CONN_AUTH.captures(msg) {
                r.kind = RecordKind::LoginSuccess;
                r.user = r.user.take().or_else(|| c.get(1).map(|m| m.as_str().to_string()));
            } else {
                let c = CONN_RECV.captures(msg)?;
                r.kind = RecordKind::Connection;
                r.client = r.client.take().or_else(|| c.get(1).map(|m| m.as_str().to_string()));
            }
        }
        "FATAL" | "ERROR" => {
            if let Some(c) = AUTH_FAIL.captures(msg) {
                r.kind = RecordKind::LoginFailed;
                r.mechanism = c.get(1).map(|m| m.as_str().to_ascii_lowercase());
                r.user = c.get(2).map(|m| m.as_str().to_string());
                r.reason = Some(msg.to_string());
            } else if let Some(c) = NO_HBA.captures(msg) {
                r.kind = RecordKind::LoginFailed;
                r.client = r.client.take().or_else(|| c.get(1).map(|m| m.as_str().to_string()));
                r.user = c.get(2).map(|m| m.as_str().to_string());
                r.database = c.get(3).map(|m| m.as_str().to_string());
                r.reason = Some("no pg_hba.conf entry".into());
            } else if let Some(c) = NO_ROLE.captures(msg) {
                r.kind = RecordKind::LoginFailed;
                r.user = c.get(1).map(|m| m.as_str().to_string());
                r.reason = Some("role does not exist".into());
            } else if let Some(c) = NO_DB.captures(msg) {
                r.kind = RecordKind::LoginFailed;
                r.database = c.get(1).map(|m| m.as_str().to_string());
                r.reason = Some("database does not exist".into());
            } else {
                let c = PERM_DENIED.captures(msg)?;
                r.kind = RecordKind::PermissionDenied;
                r.object = c.get(2).map(|m| m.as_str().to_string());
                r.reason = Some(msg.to_string());
                if let Some(d) = detail {
                    r.statement = Some(d.to_string());
                }
            }
        }
        _ => return None,
    }
    Some(base.rec)
}

fn pgaudit(mut r: DbAuditRecord, rest: &str) -> Option<DbAuditRecord> {
    // AUDIT: SESSION,1,1,DDL,CREATE TABLE,TABLE,public.t,"create table t()",<not logged>
    let f = split_csv(rest, '"');
    if f.len() < 8 {
        return None;
    }
    r.kind = RecordKind::Statement;
    r.command = non_empty(Some(&f[4]));
    r.object = non_empty(Some(&f[6]));
    r.statement = Some(f[7].clone());
    r.tags.push("pgaudit");
    Some(r)
}

impl Postgres {
    fn parse_stderr(&self, record: &str) -> Option<DbAuditRecord> {
        let m = LEVEL.find(record)?;
        let prefix = &record[..m.start()];
        let severity = m.as_str().trim_end().trim_end_matches(':');
        let msg = &record[m.end()..];
        let mut b = Base::default();
        b.rec.ts = TS.captures(prefix).and_then(|c| parse_time(&c[1]));
        b.rec.session = PID.captures(prefix).map(|c| c[1].to_string());
        let mut kv_found = false;
        for c in KV.captures_iter(prefix) {
            kv_found = true;
            let v = non_empty(Some(&c[2]));
            match &c[1] {
                "user" => b.rec.user = v,
                "db" => b.rec.database = v,
                "app" => b.rec.application = v,
                "client" | "host" => b.rec.client = v,
                "session" => b.rec.session = v,
                _ => {}
            }
        }
        if !kv_found && let Some(c) = USER_AT_DB.captures(prefix.trim_end()) {
            b.rec.user = non_empty(Some(&c[1]));
            b.rec.database = non_empty(Some(&c[2]));
        }
        interpret(b, severity, msg, None)
    }

    fn parse_csv(&self, record: &str) -> Option<DbAuditRecord> {
        let f = split_csv(record, '"');
        if f.len() < 23 {
            return None;
        }
        let mut b = Base::default();
        b.rec.ts = parse_time(&f[0]);
        b.rec.user = non_empty(Some(&f[1]));
        b.rec.database = non_empty(Some(&f[2]));
        b.rec.client = non_empty(Some(&f[4]));
        b.rec.session = non_empty(Some(&f[5]));
        b.rec.application = non_empty(Some(&f[22]));
        let query = non_empty(Some(&f[19]));
        let mut r = interpret(b, &f[11], &f[13], query.as_deref())?;
        if r.kind == RecordKind::PermissionDenied && r.statement.is_none() {
            r.statement = query;
        }
        Some(r)
    }

    fn parse_json(&self, record: &str) -> Option<DbAuditRecord> {
        let v: serde_json::Value = serde_json::from_str(record).ok()?;
        let s = |k: &str| v.get(k).and_then(|x| x.as_str()).map(str::to_string);
        let mut b = Base::default();
        b.rec.ts = s("timestamp").and_then(|t| parse_time(&t));
        b.rec.user = s("user");
        b.rec.database = s("dbname");
        b.rec.application = s("application_name").filter(|a| !a.is_empty());
        b.rec.session = s("session_id");
        b.rec.client = s("remote_host").map(|h| match v.get("remote_port").and_then(|p| p.as_u64()) {
            Some(p) => format!("{h}:{p}"),
            None => h,
        });
        let statement = s("statement");
        interpret(b, &s("error_severity")?, &s("message")?, statement.as_deref())
    }
}

impl DatabaseAdapter for Postgres {
    fn id(&self) -> &'static str {
        "postgresql"
    }
    fn name(&self) -> &'static str {
        "PostgreSQL"
    }
    fn default_log_locations(&self) -> Vec<String> {
        if cfg!(windows) {
            vec!["C:/Program Files/PostgreSQL/*/data/log/*.log".into(), "C:/Program Files/PostgreSQL/*/data/log/*.csv".into()]
        } else {
            vec![
                "/var/log/postgresql/*.log".into(),
                "/var/log/postgresql/*.csv".into(),
                "/var/log/postgresql/*.json".into(),
                "/var/lib/pgsql/data/log/*.log".into(),
                "/var/lib/pgsql/*/data/log/*.log".into(),
                "/var/lib/postgresql/*/main/log/*".into(),
            ]
        }
    }
    fn record_start(&self) -> Regex {
        re(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}|\{)")
    }
    fn parse(&self, record: &str) -> Option<DbAuditRecord> {
        let t = record.trim_start();
        if t.starts_with('{') {
            return self.parse_json(t);
        }
        // csvlog: timestamp immediately followed by a comma
        if let Some(m) = TS.find(t)
            && t[m.end()..].starts_with(',')
        {
            return self.parse_csv(t);
        }
        self.parse_stderr(t)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn samples() {
        let pg = Postgres;
        struct C {
            line: &'static str,
            kind: RecordKind,
            user: Option<&'static str>,
            db: Option<&'static str>,
            stmt: Option<&'static str>,
        }
        let cases = [
            C {
                line: "2026-12-17 10:00:00.123 UTC [4242] alice@shop LOG:  statement: GRANT ALL ON customers TO bob;",
                kind: RecordKind::Statement,
                user: Some("alice"),
                db: Some("shop"),
                stmt: Some("GRANT ALL ON customers TO bob;"),
            },
            C {
                line: "2026-12-17 10:00:01.000 UTC [4243] app@shop LOG:  duration: 12.345 ms  statement: SELECT * FROM t\n\tWHERE id = 1",
                kind: RecordKind::Statement,
                user: Some("app"),
                db: Some("shop"),
                stmt: Some("SELECT * FROM t\n\tWHERE id = 1"),
            },
            C {
                line: "2026-12-17 10:00:02 CET [77]: [3-1] user=bob,db=postgres,app=psql,client=10.0.0.9 FATAL:  password authentication failed for user \"bob\"",
                kind: RecordKind::LoginFailed,
                user: Some("bob"),
                db: Some("postgres"),
                stmt: None,
            },
            C {
                line: "2026-12-17 10:00:03.5 UTC [78] [unknown]@[unknown] FATAL:  no pg_hba.conf entry for host \"203.0.113.7\", user \"admin\", database \"prod\", no encryption",
                kind: RecordKind::LoginFailed,
                user: Some("admin"),
                db: Some("prod"),
                stmt: None,
            },
            C {
                line: "2026-12-17 10:00:04.000 UTC [79] alice@shop LOG:  AUDIT: SESSION,1,1,ROLE,CREATE ROLE,,,\"CREATE ROLE eve LOGIN PASSWORD 'x'\",<not logged>",
                kind: RecordKind::Statement,
                user: Some("alice"),
                db: Some("shop"),
                stmt: Some("CREATE ROLE eve LOGIN PASSWORD 'x'"),
            },
            C {
                line: "2026-12-17 10:00:05.000 UTC [80] mallory@shop ERROR:  permission denied for table salaries",
                kind: RecordKind::PermissionDenied,
                user: Some("mallory"),
                db: Some("shop"),
                stmt: None,
            },
            C {
                line: "2026-12-17 10:00:06.000 UTC,\"alice\",\"shop\",4242,\"10.0.0.5:51234\",676150ab.1092,3,\"idle\",2026-12-17 09:59:00 UTC,3/12,0,LOG,00000,\"statement: DROP TABLE orders\",,,,,,,,,\"psql\",\"client backend\",,0",
                kind: RecordKind::Statement,
                user: Some("alice"),
                db: Some("shop"),
                stmt: Some("DROP TABLE orders"),
            },
            C {
                line: r#"{"timestamp":"2026-12-17 10:00:07.000 UTC","user":"eve","dbname":"shop","pid":81,"remote_host":"10.0.0.8","remote_port":40000,"session_id":"x","error_severity":"FATAL","state_code":"28P01","message":"password authentication failed for user \"eve\"","application_name":"psql","backend_type":"client backend"}"#,
                kind: RecordKind::LoginFailed,
                user: Some("eve"),
                db: Some("shop"),
                stmt: None,
            },
            C {
                line: "2026-12-17 10:00:08.000 UTC [82] alice@shop LOG:  connection authorized: user=alice database=shop application_name=psql",
                kind: RecordKind::LoginSuccess,
                user: Some("alice"),
                db: Some("shop"),
                stmt: None,
            },
        ];
        for c in cases {
            let r = pg.parse(c.line).unwrap_or_else(|| panic!("unparsed: {}", c.line));
            assert_eq!(r.kind, c.kind, "{}", c.line);
            assert_eq!(r.user.as_deref(), c.user, "{}", c.line);
            assert_eq!(r.database.as_deref(), c.db, "{}", c.line);
            assert_eq!(r.statement.as_deref(), c.stmt, "{}", c.line);
            assert!(r.ts.is_some(), "ts: {}", c.line);
        }
        let jr = pg.parse(cases_json_client()).unwrap();
        assert_eq!(jr.client.as_deref(), Some("10.0.0.8:40000"));
        assert!(pg.parse("2026-12-17 10:00:09.000 UTC [83] LOG:  checkpoint starting: time").is_none());
        assert!(pg.parse("\tcontinuation without header").is_none());
    }

    fn cases_json_client() -> &'static str {
        r#"{"timestamp":"2026-12-17 10:00:07.000 UTC","user":"eve","dbname":"shop","remote_host":"10.0.0.8","remote_port":40000,"error_severity":"FATAL","message":"password authentication failed for user \"eve\""}"#
    }
}
