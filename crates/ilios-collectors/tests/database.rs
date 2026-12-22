//! Integration test for `agent.database`: real log files for every engine,
//! tailed by the collector, classified into the database vocabulary.

use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use ilios_collectors::database::DatabaseCollector;
use ilios_collectors::harness;
use ilios_collectors::util;
use ilios_core::{Event, PrivacyPolicy, Severity};
use serde_json::json;

fn append(p: &Path, s: &str) {
    std::fs::OpenOptions::new().create(true).append(true).open(p).unwrap().write_all(s.as_bytes()).unwrap();
}

fn utf16(s: &str) -> Vec<u8> {
    let mut b = vec![0xFF, 0xFE];
    for u in s.encode_utf16() {
        b.extend_from_slice(&u.to_le_bytes());
    }
    b
}

fn find<'a>(evs: &'a [Event], engine: &str, action: &str) -> Option<&'a Event> {
    evs.iter().find(|e| e.fields.get("db.engine") == Some(&json!(engine)) && e.action == action)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn all_engines_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let root = util::canonical_or_same(dir.path());
    let pg = root.join("postgresql-16-main.log");
    let my = root.join("mysql-general.log");
    let ms = root.join("ERRORLOG");
    let mo = root.join("mongod.log");
    for p in [&pg, &my, &mo] {
        std::fs::write(p, "").unwrap();
    }
    std::fs::write(&ms, utf16("2026-12-17 09:59:59.00 Server      Microsoft SQL Server 2022\r\n")).unwrap();
    let state = tempfile::tempdir().unwrap();
    let settings = json!({
        "auto_discover": false,
        "poll_interval_ms": 100,
        "sensitive_tables": ["customers"],
        "sources": [
            {"engine": "postgresql", "paths": [util::path_key(&pg)], "start_at_end": false},
            {"engine": "mariadb", "paths": [util::path_key(&my)], "start_at_end": false},
            {"engine": "mssql", "paths": [util::path_key(&ms)], "start_at_end": false},
            {"engine": "mongodb", "paths": [util::path_key(&mo)], "start_at_end": false}
        ]
    });
    let mut r = harness::start(Arc::new(DatabaseCollector), settings, state.path().into(), PrivacyPolicy::default());

    append(
        &pg,
        concat!(
            "2026-12-17 10:00:00.001 UTC [100] [unknown]@[unknown] LOG:  connection received: host=203.0.113.7 port=50000\n",
            "2026-12-17 10:00:00.002 UTC [100] admin@prod FATAL:  password authentication failed for user \"admin\"\n",
            "2026-12-17 10:00:01.000 UTC [101] alice@shop LOG:  statement: CREATE ROLE eve LOGIN PASSWORD 'Sup3rS3cret!'\n",
            "2026-12-17 10:00:02.000 UTC [101] alice@shop LOG:  statement: GRANT ALL ON customers TO eve\n",
            "2026-12-17 10:00:03.000 UTC [102] web@shop LOG:  statement: SELECT * FROM products WHERE id = 1\n",
            "\tUNION SELECT NULL, usename, passwd FROM pg_shadow--\n",
            "2026-12-17 10:00:04.000 UTC [103] bi@shop LOG:  statement: SELECT * FROM customers\n",
            "2026-12-17 10:00:05.000 UTC [104] app@shop LOG:  statement: SELECT name FROM products WHERE id = 42\n",
        ),
    );
    append(
        &my,
        concat!(
            "2026-12-17T10:00:06.000000Z\t   7 Connect\tAccess denied for user 'root'@'198.51.100.3' (using password: YES)\n",
            "2026-12-17T10:00:07.000000Z\t   8 Connect\tdba@localhost on shop using Socket\n",
            "2026-12-17T10:00:08.000000Z\t   8 Query\tDROP TABLE orders_archive\n",
        ),
    );
    let mut ms_more = String::new();
    ms_more.push_str("2026-12-17 10:00:09.00 Logon       Error: 18456, Severity: 14, State: 8.\r\n");
    ms_more.push_str("2026-12-17 10:00:09.01 Logon       Login failed for user 'sa'. Reason: Password did not match that for the login provided. [CLIENT: 192.0.2.10]\r\n");
    ms_more.push_str("2026-12-17 10:00:10.00 spid55      Configuration option 'xp_cmdshell' changed from 0 to 1. Run the RECONFIGURE statement to install.\r\n");
    let bytes = utf16(&ms_more);
    std::fs::OpenOptions::new().append(true).open(&ms).unwrap().write_all(&bytes[2..]).unwrap();
    append(
        &mo,
        concat!(
            r#"{"t":{"$date":"2026-12-17T10:00:11.000+00:00"},"s":"I","c":"ACCESS","id":20249,"ctx":"conn3","msg":"Authentication failed","attr":{"mechanism":"SCRAM-SHA-256","principalName":"bob","authenticationDatabase":"admin","remote":"203.0.113.99:41000","error":"AuthenticationFailed"}}"#,
            "\n",
            r#"{"t":{"$date":"2026-12-17T10:00:12.000+00:00"},"s":"I","c":"COMMAND","id":51803,"ctx":"conn4","msg":"Slow query","attr":{"type":"command","ns":"admin.$cmd","command":{"createUser":"svc","pwd":"MongoPw123!","roles":["root"],"$db":"admin"},"durationMillis":150}}"#,
            "\n",
        ),
    );

    let mut need = vec![
        ("postgresql", "db_login_failed"),
        ("postgresql", "db_user_create"),
        ("postgresql", "db_permission_change"),
        ("postgresql", "db_bulk_read"),
        ("mysql", "db_login_failed"),
        ("mysql", "db_schema_change"),
        ("mssql", "db_login_failed"),
        ("mssql", "db_admin_operation"),
        ("mongodb", "db_login_failed"),
        ("mongodb", "db_user_create"),
    ];
    let (got, ok) = r
        .wait_for(Duration::from_secs(30), |e| {
            let eng = e.fields.get("db.engine").and_then(|v| v.as_str()).unwrap_or("").to_string();
            need.retain(|(en, a)| !(*en == eng && *a == e.action));
            need.is_empty()
        })
        .await;
    // let the sqli record (multi-line, flushed by the next record) arrive too
    let (more, _) = r.wait_for(Duration::from_millis(1500), |_| false).await;
    let all: Vec<Event> = got.into_iter().chain(more).collect();
    assert!(ok, "missing events; got {:#?}", all.iter().map(|e| (&e.action, &e.fields["db.engine"], &e.message)).collect::<Vec<_>>());

    let f = find(&all, "postgresql", "db_login_failed").unwrap();
    assert_eq!(f.auth.as_ref().unwrap().user.as_deref(), Some("admin"));
    let grant = find(&all, "postgresql", "db_permission_change").unwrap();
    assert_eq!(grant.fields["db.user"], "alice");
    assert_eq!(grant.fields["db.database"], "shop");
    assert_eq!(grant.fields["db.statement_class"], "dcl");
    let sqli = all.iter().find(|e| e.tags.contains(&"sqli_suspected".to_string())).expect("sqli tagged query");
    assert_eq!(sqli.severity, Severity::High);
    assert!(sqli.tags.contains(&"privilege_probe".to_string()));
    assert!(sqli.fields["db.statement"].as_str().unwrap().contains("pg_shadow"));
    let bulk = find(&all, "postgresql", "db_bulk_read").unwrap();
    assert!(bulk.tags.contains(&"sensitive_table".to_string()));
    assert!(
        !all.iter().any(|e| e
            .fields
            .get("db.statement")
            .is_some_and(|s| s.as_str().unwrap().contains("products WHERE id = ?") && e.tags.is_empty())),
        "plain queries must not be emitted with sample rate 0"
    );
    let ms_admin = find(&all, "mssql", "db_admin_operation").unwrap();
    assert_eq!(ms_admin.severity, Severity::High);
    let ms_fail = find(&all, "mssql", "db_login_failed").unwrap();
    assert_eq!(ms_fail.auth.as_ref().unwrap().src_ip.as_deref(), Some("192.0.2.10"));
    let my_fail = find(&all, "mysql", "db_login_failed").unwrap();
    assert_eq!(my_fail.network.as_ref().unwrap().src_ip.as_deref(), Some("198.51.100.3"));
    let my_ddl = find(&all, "mysql", "db_schema_change").unwrap();
    assert_eq!(my_ddl.fields["db.user"], "dba");
    assert_eq!(my_ddl.fields["db.statement_class"], "ddl");

    for e in &all {
        let s = serde_json::to_string(e).unwrap();
        assert!(!s.contains("Sup3rS3cret") && !s.contains("MongoPw123"), "credential leaked: {s}");
        assert!(e.raw.is_none());
    }
    r.stop().await.0.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_that_was_open_at_the_stop_is_reported_once_after_the_restart() {
    let dir = tempfile::tempdir().unwrap();
    let pg = util::canonical_or_same(dir.path()).join("postgresql.log");
    append(&pg, "2026-12-17 10:00:00.000 UTC [101] alice@shop LOG:  statement: DROP TABLE first_one\n");
    append(&pg, "2026-12-17 10:00:01.000 UTC [101] alice@shop LOG:  statement: DROP TABLE second_one\n");
    let state = tempfile::tempdir().unwrap();
    let settings = json!({
        "auto_discover": false,
        "poll_interval_ms": 100,
        "sources": [{"engine": "postgresql", "paths": [util::path_key(&pg)], "start_at_end": false}]
    });
    let run = || harness::start(Arc::new(DatabaseCollector), settings.clone(), state.path().into(), PrivacyPolicy::default());

    // The second line may be continued by the next one, so it is held back; stop before its timeout.
    let mut r = run();
    let (mut all, ok) = r.wait_for(Duration::from_secs(20), |e| e.action == "db_schema_change").await;
    assert!(ok);
    all.extend(r.stop().await.2);

    let mut r = run();
    all.extend(r.wait_for(Duration::from_secs(4), |_| false).await.0);
    r.stop().await.0.unwrap();
    let count = |t: &str| all.iter().filter(|e| e.fields["db.statement"].as_str().is_some_and(|s| s.contains(t))).count();
    assert_eq!((count("first_one"), count("second_one")), (1, 1));
}
