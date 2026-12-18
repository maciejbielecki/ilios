//! MongoDB adapter: structured JSON log (4.4+) and the Enterprise/Percona
//! JSON audit log (`atype` records).

use ilios_core::Severity;
use regex::Regex;
use serde_json::Value;

use super::{DatabaseAdapter, DbAuditRecord, RecordKind};
use crate::logparse::parse_time;

/// MongoDB adapter.
#[derive(Debug, Default)]
pub struct Mongodb;

/// Map a MongoDB command / audit type to (action, severity).
pub fn command_action(cmd: &str) -> Option<(&'static str, Severity)> {
    Some(match cmd {
        "createUser" => ("db_user_create", Severity::Medium),
        "dropUser" | "dropAllUsersFromDatabase" => ("db_user_delete", Severity::Medium),
        "updateUser"
        | "grantRolesToUser"
        | "revokeRolesFromUser"
        | "createRole"
        | "updateRole"
        | "dropRole"
        | "dropAllRolesFromDatabase"
        | "grantRolesToRole"
        | "revokeRolesFromRole"
        | "grantPrivilegesToRole"
        | "revokePrivilegesFromRole" => ("db_permission_change", Severity::Medium),
        "dropDatabase" => ("db_schema_change", Severity::High),
        "drop" | "dropCollection" | "dropIndexes" | "dropIndex" | "renameCollection" => ("db_schema_change", Severity::Medium),
        "create" | "createCollection" | "createIndexes" | "createIndex" | "collMod" | "createDatabase" => {
            ("db_schema_change", Severity::Low)
        }
        "shutdown"
        | "setParameter"
        | "fsync"
        | "compact"
        | "repairDatabase"
        | "killOp"
        | "replSetReconfig"
        | "logRotate"
        | "setFeatureCompatibilityVersion"
        | "addShard"
        | "removeShard"
        | "enableSharding"
        | "applicationMessage"
        | "killCursors"
        | "auditConfigure"
        | "setAuditConfig" => (
            "db_admin_operation",
            if cmd == "shutdown" || cmd == "auditConfigure" || cmd == "setAuditConfig" { Severity::High } else { Severity::Low },
        ),
        _ => return None,
    })
}

fn s(v: &Value, p: &str) -> Option<String> {
    v.pointer(p).and_then(|x| x.as_str()).map(str::to_string)
}

fn date(v: &Value, p: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    let d = v.pointer(p)?;
    if let Some(s) = d.as_str() {
        return parse_time(s);
    }
    if let Some(s) = d.get("$date").and_then(|x| x.as_str()) {
        return parse_time(s);
    }
    d.get("$date").and_then(|x| x.as_i64()).and_then(chrono::DateTime::from_timestamp_millis)
}

/// Render a command with all literal values replaced by `"?"` (keys, the
/// command target and `$db` are kept). MongoDB documents carry user data and
/// credentials (`pwd`), so values are never emitted.
pub fn shape(v: &Value, keep_key: Option<&str>) -> Value {
    match v {
        Value::Object(m) => Value::Object(
            m.iter()
                .map(|(k, val)| {
                    let keep = val.is_string() && (Some(k.as_str()) == keep_key || k == "$db" || k == "db");
                    (k.clone(), if keep { val.clone() } else { shape(val, None) })
                })
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.iter().map(|x| shape(x, None)).collect()),
        Value::Null | Value::Bool(_) => v.clone(),
        _ => Value::String("?".into()),
    }
}

const READ_WRITE_COMMANDS: &[&str] = &[
    "find",
    "aggregate",
    "count",
    "distinct",
    "insert",
    "update",
    "delete",
    "findAndModify",
    "getMore",
    "mapReduce",
    "listCollections",
    "listDatabases",
    "listIndexes",
    "usersInfo",
    "rolesInfo",
    "explain",
];

/// The command name of a command document. JSON object key order is not
/// preserved by the parser, so known command names are looked up first.
fn command_name(cmd: &serde_json::Map<String, Value>) -> String {
    cmd.keys()
        .find(|k| command_action(k).is_some() || READ_WRITE_COMMANDS.contains(&k.as_str()))
        .or_else(|| {
            cmd.keys()
                .find(|k| !k.starts_with('$') && !matches!(k.as_str(), "lsid" | "txnNumber" | "comment" | "readConcern" | "writeConcern"))
        })
        .cloned()
        .unwrap_or_default()
}

fn has_js(v: &Value) -> bool {
    match v {
        Value::Object(m) => m.iter().any(|(k, v)| k == "$where" || k == "$function" || k == "$accumulator" || has_js(v)),
        Value::Array(a) => a.iter().any(has_js),
        _ => false,
    }
}

impl Mongodb {
    fn structured(&self, v: &Value) -> Option<DbAuditRecord> {
        let id = v.get("id").and_then(|x| x.as_i64()).unwrap_or(0);
        let msg = s(v, "/msg").unwrap_or_default();

        let mut r = DbAuditRecord { ts: date(v, "/t"), session: s(v, "/ctx"), ..Default::default() };
        if id == 20249 || msg == "Authentication failed" {
            r.kind = RecordKind::LoginFailed;
            r.user = s(v, "/attr/principalName").or_else(|| s(v, "/attr/user"));
            r.database = s(v, "/attr/authenticationDatabase").or_else(|| s(v, "/attr/db"));
            r.client = s(v, "/attr/remote").or_else(|| s(v, "/attr/client"));
            r.mechanism = s(v, "/attr/mechanism");
            r.reason = s(v, "/attr/error").or(Some(msg));
            return Some(r);
        }
        if id == 20250 || msg == "Authentication succeeded" || msg == "Successfully authenticated" {
            r.kind = RecordKind::LoginSuccess;
            r.user = s(v, "/attr/principalName").or_else(|| s(v, "/attr/user"));
            return Some(r);
        }
        if let Some(cmd) = v.pointer("/attr/command").and_then(|c| c.as_object()) {
            // slow query / command log entries
            let name = command_name(cmd);
            let ns = s(v, "/attr/ns");
            r.database = ns.as_deref().and_then(|n| n.split('.').next()).map(str::to_string).or_else(|| s(v, "/attr/command/$db"));
            r.object = ns.clone();
            r.application = s(v, "/attr/appName");
            r.user = s(v, "/attr/authenticatedUser").or_else(|| s(v, "/attr/user"));
            r.client = s(v, "/attr/remote");
            r.rows = v.pointer("/attr/nreturned").and_then(|x| x.as_u64());
            r.duration_ms = v.pointer("/attr/durationMillis").and_then(|x| x.as_f64());
            r.command = Some(name.clone());
            r.kind = RecordKind::Statement;
            // the "statement" for classification is a compact rendering of the command
            r.statement = Some(format!("{name} {}", shape(&Value::Object(cmd.clone()), Some(&name))));
            if let Some((action, sev)) = command_action(&name) {
                r.action_override = Some(action);
                r.severity_hint = Some(sev);
            } else {
                r.action_override = Some("db_query");
                if (name == "find" && cmd.get("filter").is_none_or(|f| f.as_object().is_some_and(|o| o.is_empty())))
                    || (name == "aggregate" && cmd.get("pipeline").is_some_and(|p| p.to_string().contains("\"$out\"")))
                {
                    r.tags.push("unfiltered_read");
                }
            }
            if has_js(&Value::Object(cmd.clone())) {
                r.tags.push("sqli_suspected");
                r.tags.push("js_execution");
            }
            return Some(r);
        }
        // explicit drop/create messages from the storage/command components
        let m = msg.as_str();
        let (action, sev, cmd) = if m.starts_with("dropDatabase") || m.starts_with("Dropping database") {
            ("db_schema_change", Severity::High, "dropDatabase")
        } else if m.starts_with("Dropping collection") || m.starts_with("Drop collection") || m == "dropCollection" {
            ("db_schema_change", Severity::Medium, "drop")
        } else if m.starts_with("createCollection") {
            ("db_schema_change", Severity::Low, "create")
        } else {
            return None;
        };
        r.kind = RecordKind::AdminMessage;
        r.action_override = Some(action);
        r.severity_hint = Some(sev);
        r.command = Some(cmd.into());
        r.database = s(v, "/attr/db");
        r.object = s(v, "/attr/namespace").or_else(|| s(v, "/attr/ns"));
        Some(r)
    }

    fn audit(&self, v: &Value) -> Option<DbAuditRecord> {
        let atype = s(v, "/atype")?;
        let result = v.get("result").and_then(|x| x.as_i64()).unwrap_or(0);
        let remote = s(v, "/remote/ip").map(|ip| match v.pointer("/remote/port").and_then(|p| p.as_u64()) {
            Some(p) => format!("{ip}:{p}"),
            None => ip,
        });
        let mut r = DbAuditRecord {
            ts: date(v, "/ts"),
            client: remote,
            user: s(v, "/users/0/user"),
            database: s(v, "/users/0/db"),
            command: Some(atype.clone()),
            ..Default::default()
        };
        if atype == "authenticate" {
            r.user = s(v, "/param/user").or(r.user);
            r.database = s(v, "/param/db").or(r.database);
            r.mechanism = s(v, "/param/mechanism");
            r.kind = if result != 0 { RecordKind::LoginFailed } else { RecordKind::LoginSuccess };
            if result != 0 {
                r.reason = Some(format!("result {result}"));
            }
            return Some(r);
        }
        let param = v.get("param").cloned().unwrap_or(Value::Null);
        r.object = s(v, "/param/ns").or_else(|| s(v, "/param/user")).or_else(|| s(v, "/param/role"));
        if atype == "authCheck" {
            let cmd = s(v, "/param/command").unwrap_or_default();
            if result == 13 {
                r.kind = RecordKind::PermissionDenied;
                r.reason = Some(format!("not authorized: {cmd}"));
                r.command = Some(cmd);
                return Some(r);
            }
            let (action, sev) = command_action(&cmd)?;
            r.kind = RecordKind::Statement;
            r.statement = Some(format!("{cmd} {}", shape(&param, None)));
            r.action_override = Some(action);
            r.severity_hint = Some(sev);
            r.command = Some(cmd);
            return Some(r);
        }
        let (action, sev) = command_action(&atype)?;
        r.kind = RecordKind::Statement;
        r.statement = Some(format!("{atype} {}", shape(&param, None)));
        r.action_override = Some(action);
        r.severity_hint = Some(sev);
        Some(r)
    }
}

impl DatabaseAdapter for Mongodb {
    fn id(&self) -> &'static str {
        "mongodb"
    }
    fn name(&self) -> &'static str {
        "MongoDB"
    }
    fn default_log_locations(&self) -> Vec<String> {
        if cfg!(windows) {
            vec!["C:/Program Files/MongoDB/Server/*/log/mongod.log".into(), "C:/Program Files/MongoDB/Server/*/log/audit*.json".into()]
        } else {
            vec!["/var/log/mongodb/mongod.log".into(), "/var/log/mongodb/audit*.json".into(), "/var/lib/mongodb/auditLog.json".into()]
        }
    }
    fn record_start(&self) -> Regex {
        #[allow(clippy::unwrap_used)]
        Regex::new(r"^\{").unwrap()
    }
    fn parse(&self, record: &str) -> Option<DbAuditRecord> {
        let v: Value = serde_json::from_str(record.trim()).ok()?;
        if v.get("atype").is_some() { self.audit(&v) } else { self.structured(&v) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn samples() {
        let m = Mongodb;
        let r = m.parse(r#"{"t":{"$date":"2026-12-17T10:00:00.000+00:00"},"s":"I","c":"ACCESS","id":20249,"ctx":"conn12","msg":"Authentication failed","attr":{"mechanism":"SCRAM-SHA-256","speculative":false,"principalName":"bob","authenticationDatabase":"admin","remote":"203.0.113.8:50123","extraInfo":{},"error":"AuthenticationFailed: SCRAM authentication failed, storedKey mismatch"}}"#).unwrap();
        assert_eq!(r.kind, RecordKind::LoginFailed);
        assert_eq!(r.user.as_deref(), Some("bob"));
        assert_eq!(r.client.as_deref(), Some("203.0.113.8:50123"));
        assert_eq!(r.mechanism.as_deref(), Some("SCRAM-SHA-256"));
        assert!(r.ts.is_some());

        let r = m.parse(r#"{"t":{"$date":"2026-12-17T10:00:01.000+00:00"},"s":"I","c":"COMMAND","id":51803,"ctx":"conn13","msg":"Slow query","attr":{"type":"command","ns":"admin.$cmd","appName":"mongosh","command":{"createUser":"eve","pwd":"xxx","roles":["root"],"$db":"admin"},"durationMillis":120}}"#).unwrap();
        assert_eq!(r.action_override, Some("db_user_create"));
        assert_eq!(r.application.as_deref(), Some("mongosh"));

        let r = m.parse(r#"{"t":{"$date":"2026-12-17T10:00:02.000+00:00"},"s":"I","c":"COMMAND","id":51803,"ctx":"conn14","msg":"Slow query","attr":{"type":"command","ns":"shop.users","command":{"find":"users","filter":{"$where":"sleep(5000) || true"},"$db":"shop"},"nreturned":3,"durationMillis":5001}}"#).unwrap();
        assert!(r.tags.contains(&"sqli_suspected") && r.tags.contains(&"js_execution"));
        assert_eq!(r.rows, Some(3));

        let r = m.parse(r#"{"t":{"$date":"2026-12-17T10:00:03.000+00:00"},"s":"I","c":"COMMAND","id":20336,"ctx":"conn15","msg":"dropDatabase","attr":{"db":"legacy"}}"#).unwrap();
        assert_eq!((r.action_override, r.database.as_deref()), (Some("db_schema_change"), Some("legacy")));

        let r = m.parse(r#"{"atype":"authenticate","ts":{"$date":"2026-12-17T10:00:04.000Z"},"local":{"ip":"127.0.0.1","port":27017},"remote":{"ip":"198.51.100.9","port":40000},"users":[],"roles":[],"param":{"user":"admin","db":"admin","mechanism":"SCRAM-SHA-1"},"result":18}"#).unwrap();
        assert_eq!(r.kind, RecordKind::LoginFailed);
        assert_eq!(r.client.as_deref(), Some("198.51.100.9:40000"));

        let r = m.parse(r#"{"atype":"grantRolesToUser","ts":{"$date":"2026-12-17T10:00:05.000Z"},"remote":{"ip":"10.0.0.2","port":1},"users":[{"user":"alice","db":"admin"}],"param":{"user":"bob","db":"shop","roles":[{"role":"dbOwner","db":"shop"}]},"result":0}"#).unwrap();
        assert_eq!((r.action_override, r.user.as_deref()), (Some("db_permission_change"), Some("alice")));

        assert!(m.parse(r#"{"t":{"$date":"2026-12-17T10:00:06.000+00:00"},"s":"I","c":"NETWORK","id":22943,"ctx":"listener","msg":"Connection accepted","attr":{"remote":"127.0.0.1:1"}}"#).is_none());
        assert!(m.parse("not json").is_none());
    }
}
