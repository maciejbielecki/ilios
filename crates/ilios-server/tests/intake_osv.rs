//! OSV synchronisation from an in-process mirror, and the matching of
//! advisories that arrive while an inventory report is evaluated.

mod pipeline_common;
#[path = "pipeline_common/zip_build.rs"]
mod zip_build;

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode as Status};
use axum::response::IntoResponse;
use ilios_server::pipeline::vuln;
use pipeline_common::*;
use reqwest::StatusCode;
use serde_json::{Value, json};

#[derive(Clone, Default)]
struct Mirror {
    files: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    asked: Arc<Mutex<Vec<String>>>,
}

impl Mirror {
    async fn start() -> (Mirror, String) {
        let m = Mirror::default();
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}/osv", l.local_addr().unwrap());
        let app = Router::new().fallback(file).with_state(m.clone());
        tokio::spawn(async move { axum::serve(l, app).await });
        (m, base)
    }

    fn put(&self, name: &str, body: impl Into<Vec<u8>>) {
        self.files.lock().unwrap().insert(format!("/osv/{name}"), body.into());
    }

    /// What was asked for since the last call.
    fn asked(&self) -> Vec<String> {
        std::mem::take(&mut *self.asked.lock().unwrap())
    }
}

async fn file(State(m): State<Mirror>, uri: axum::http::Uri, h: HeaderMap) -> impl IntoResponse {
    m.asked.lock().unwrap().push(uri.path().to_string());
    let Some(body) = m.files.lock().unwrap().get(uri.path()).cloned() else { return Status::NOT_FOUND.into_response() };
    let etag = format!("\"{}\"", ilios_server::crypto::sha256_hex(&body));
    if h.get("if-none-match").is_some_and(|v| v.to_str().is_ok_and(|v| v == etag)) {
        return Status::NOT_MODIFIED.into_response();
    }
    ([("etag", etag)], body).into_response()
}

/// An advisory for `package`, fixed in `fixed`.
fn advisory(id: &str, modified: &str, ecosystem: &str, package: &str, fixed: &str) -> Value {
    json!({ "id": id, "summary": format!("{package}: flaw"), "modified": modified, "published": modified,
        "affected": [{ "package": { "ecosystem": ecosystem, "name": package },
            "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }, { "fixed": fixed }] }] }] })
}

fn archive(list: &[Value], zip64: bool) -> Vec<u8> {
    let files: Vec<(String, Vec<u8>)> =
        list.iter().map(|a| (format!("{}.json", a["id"].as_str().unwrap()), serde_json::to_vec(a).unwrap())).collect();
    let refs: Vec<(&str, &[u8])> = files.iter().map(|(n, b)| (n.as_str(), b.as_slice())).collect();
    zip_build::build(&refs, zip64)
}

fn inventory(pkgs: Value) -> ilios_core::Event {
    ilios_core::Event::new("linux.packages", ilios_core::EventCategory::Inventory, "software_inventory").field("packages", pkgs)
}

async fn computer(srv: &TestServer, admin: &Client, name: &str, os: (&str, &str), version: &str) -> Agent {
    let mut a = enroll(srv, admin, None, name).await;
    sqlx::query("UPDATE agents SET os_name = $2, os_version = $3 WHERE id = $1")
        .bind(a.id)
        .bind(os.0)
        .bind(os.1)
        .execute(&srv.state.db)
        .await
        .unwrap();
    a.send(&[inventory(json!([{ "name": "openssl", "version": version, "source": "dpkg" }]))]).await;
    wait_for(20, "inventory stored", || async {
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM software_inventory WHERE agent_id = $1")
            .bind(a.id)
            .fetch_one(&srv.state.db)
            .await
            .unwrap();
        (n == 1).then_some(())
    })
    .await;
    a
}

/// Wait until every ecosystem was tried after `f` was called.
async fn after<Fut: Future<Output = (StatusCode, Value)>>(c: &Client, f: Fut) -> Value {
    let since = chrono::Utc::now();
    let (s, b) = f.await;
    assert!(s.is_success(), "{b}");
    wait_for(30, "the synchronisation", || async {
        let (_, v) = c.get("/vulnerabilities/sync").await;
        let time = |e: &Value, k: &str| serde_json::from_value::<chrono::DateTime<chrono::Utc>>(e[k].clone()).ok();
        let list = v["ecosystems"].as_array().unwrap();
        let done = |e: &Value| {
            time(e, "last_attempt_at").is_some_and(|t| t > since) && time(e, "next_run_at").is_some_and(|t| t > chrono::Utc::now())
        };
        list.iter().all(done).then_some(v)
    })
    .await
}

async fn findings(c: &Client, a: &Agent, status: &str) -> Vec<String> {
    let (_, f) = c.get(&format!("/vulnerabilities/findings?agent_id={}&status={status}", a.id)).await;
    let mut v: Vec<String> = f["items"].as_array().unwrap().iter().map(|f| f["advisory_id"].as_str().unwrap().to_string()).collect();
    v.sort();
    v
}

#[tokio::test]
async fn archive_first_then_single_changes() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let deb12 = computer(&srv, &admin, "deb-12", ("Debian GNU/Linux 12 (bookworm)", "12"), "3.0.9-1").await;
    let ubuntu = computer(&srv, &admin, "ubu-22", ("Ubuntu 22.04.4 LTS", "22.04"), "3.0.9-1").await;
    let (mirror, base) = Mirror::start().await;
    let old = "2026-01-01T00:00:00Z";
    let mut all = vec![
        advisory("DSA-1", old, "Debian:12", "openssl", "3.0.11-1"),
        advisory("DSA-2", old, "Debian:13", "openssl", "3.5.0-1"),
        advisory("USN-1", old, "Ubuntu:22.04:LTS", "openssl", "3.0.9-2"),
        json!({ "id": "DSA-W", "withdrawn": old, "modified": old }),
        json!({ "id": "DSA-X", "modified": old, "affected": [] }),
    ];
    all.extend((0..450).map(|i| advisory(&format!("DSA-F{i}"), old, "Debian:12", &format!("pkg{i}"), "2")));
    mirror.put("Debian/all.zip", archive(&all, true));
    mirror.put("Debian/modified_id.csv", format!("{old},DSA-1\n{old},DSA-2\n"));

    // off after an upgrade
    let (_, v) = admin.get("/vulnerabilities/sync").await;
    assert_eq!((v["enabled"].clone(), v["ecosystems"].clone()), (json!(false), json!([])), "{v}");
    assert_eq!(admin.post("/vulnerabilities/sync/run", json!({})).await.0, StatusCode::CONFLICT);

    let v = after(&admin, admin.put("/vulnerabilities/sync", json!({ "enabled": true, "base_url": base, "ecosystems": ["Debian"] }))).await;
    let e = &v["ecosystems"][0];
    assert_eq!((e["last_result"].clone(), e["last_error"].clone()), (json!("ok"), json!("")), "{v}");
    assert_eq!(e["last_counts"], json!({ "read": 455, "stored": 453, "withdrawn": 0, "skipped": 1 }));
    assert_eq!(mirror.asked(), ["/osv/Debian/modified_id.csv", "/osv/Debian/all.zip"]);
    assert!(!srv.dir.path().join("data/osv-download.tmp").exists());
    // each computer meets only the advisories of its own release
    wait_for(20, "findings", || async { (findings(&admin, &deb12, "open").await == ["DSA-1"]).then_some(()) }).await;
    wait_for(20, "findings", || async { (findings(&admin, &ubuntu, "open").await == ["USN-1"]).then_some(()) }).await;

    // later: only what changed
    let new = "2026-02-02T00:00:00Z";
    mirror.put("Debian/DSA-3.json", advisory("DSA-3", new, "Debian:12", "openssl", "3.0.12-1").to_string());
    mirror.put("Debian/DSA-1.json", json!({ "id": "DSA-1", "modified": new, "withdrawn": new }).to_string());
    mirror.put("Debian/modified_id.csv", format!("{new},DSA-3\n{new},DSA-1\n{new},DSA-gone\n2025-12-31T00:00:00Z,DSA-2\n"));
    let v = after(&admin, admin.post("/vulnerabilities/sync/run", json!({}))).await;
    assert_eq!(v["ecosystems"][0]["last_counts"], json!({ "read": 2, "stored": 1, "withdrawn": 1, "skipped": 1 }), "{v}");
    assert!(!mirror.asked().iter().any(|p| p.ends_with("all.zip")));
    wait_for(20, "the new finding", || async { (findings(&admin, &deb12, "open").await == ["DSA-3"]).then_some(()) }).await;

    // many changes: the archive again, but only the changed ones are stored
    let newer = "2026-03-03T00:00:00Z";
    all.push(advisory("DSA-4", newer, "Debian:12", "openssl", "3.0.13-1"));
    mirror.put("Debian/all.zip", archive(&all, false));
    mirror.put("Debian/modified_id.csv", (0..600).map(|i| format!("{newer},DSA-N{i}\n")).collect::<String>());
    let v = after(&admin, admin.post("/vulnerabilities/sync/run", json!({}))).await;
    // DSA-1 is back in this archive
    assert_eq!(v["ecosystems"][0]["last_counts"]["stored"], json!(2), "{v}");
    assert!(audit_actions(&srv).await.iter().any(|a| a == "vulnerability.sync"));
    srv.stop().await;
}

#[tokio::test]
async fn broken_sources_and_permissions() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let (mirror, base) = Mirror::start().await;
    for b in [
        json!({ "base_url": "ftp://x" }),
        json!({ "interval_hours": 0 }),
        json!({ "ecosystems": ["../x"] }),
        json!({ "base_url": "http://x/?a=b" }),
    ] {
        assert_eq!(admin.put("/vulnerabilities/sync", b).await.0, StatusCode::UNPROCESSABLE_ENTITY);
    }
    let analyst = srv.user(&admin, "ana", "analyst").await;
    assert_eq!(analyst.put("/vulnerabilities/sync", json!({ "enabled": true })).await.0, StatusCode::FORBIDDEN);

    // a mirror with only the archive works; a damaged archive is reported
    // One advisory that the database refuses does not keep the others away.
    sqlx::query("ALTER TABLE vulnerability_advisories ADD CONSTRAINT t CHECK (id <> 'BAD')").execute(&srv.state.db).await.unwrap();
    let npm = ["BAD", "GHSA-1"].map(|id| advisory(id, "2026-01-01T00:00:00Z", "npm", "left-pad", "2.0.0"));
    mirror.put("npm/all.zip", archive(&npm, false));
    let mut damaged = archive(&[advisory("PY-1", "2026-01-01T00:00:00Z", "PyPI", "x", "2.0.0")], false);
    damaged.truncate(damaged.len() - 30);
    mirror.put("PyPI/all.zip", damaged);
    let v = after(
        &admin,
        admin.put("/vulnerabilities/sync", json!({ "enabled": true, "base_url": base, "ecosystems": ["npm", "PyPI", "Go"] })),
    )
    .await;
    let of = |v: &Value, n: &str| v["ecosystems"].as_array().unwrap().iter().find(|e| e["ecosystem"] == n).cloned().unwrap();
    assert_eq!(of(&v, "npm")["last_result"], "ok", "{v}");
    assert_eq!((&of(&v, "npm")["last_counts"]["stored"], &of(&v, "npm")["last_counts"]["skipped"]), (&json!(1), &json!(1)), "{v}");
    assert!(of(&v, "PyPI")["last_error"].as_str().unwrap().contains("not a usable ZIP archive"), "{v}");
    assert!(of(&v, "Go")["last_error"].as_str().unwrap().contains("404"), "{v}");
    let c = serde_json::to_value(ilios_server::intake::components(&srv.state).await).unwrap();
    assert!(c[0]["state"] == "warning" && c[0]["detail"].as_str().unwrap().contains("OSV Go"), "{c}");

    // unchanged archive: not transferred, nothing stored
    let v = after(&admin, admin.post("/vulnerabilities/sync/run", json!({}))).await;
    assert_eq!((of(&v, "npm")["last_result"].clone(), of(&v, "npm")["last_counts"]["read"].clone()), (json!("unchanged"), json!(0)), "{v}");
    srv.stop().await;
}

/// One line of the index with a time in the far future does not end the
/// synchronisation, and a server that stored such a time recovers.
#[tokio::test]
async fn a_change_from_the_future_does_not_hide_the_others() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let (mirror, base) = Mirror::start().await;
    let (old, new) = ("2026-01-01T00:00:00Z", "2026-02-02T00:00:00Z");
    let first = advisory("DSA-1", old, "Debian:12", "openssl", "3.0.11-1");
    mirror.put("Debian/all.zip", archive(std::slice::from_ref(&first), false));
    mirror.put("Debian/modified_id.csv", format!("9999-01-01T00:00:00Z,DSA-X\n{old},DSA-1\n"));
    after(&admin, admin.put("/vulnerabilities/sync", json!({ "enabled": true, "base_url": base, "ecosystems": ["Debian"] }))).await;
    mirror.asked();
    let until = || async {
        sqlx::query_scalar::<_, Option<chrono::DateTime<chrono::Utc>>>("SELECT changed_until FROM osv_ecosystems")
            .fetch_one(&srv.state.db)
            .await
            .unwrap()
            .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
    };
    assert_eq!(until().await.as_deref(), Some(old));

    mirror.put("Debian/DSA-2.json", advisory("DSA-2", new, "Debian:12", "openssl", "3.0.12-1").to_string());
    mirror.put("Debian/modified_id.csv", format!("9999-01-01T00:00:00Z,DSA-X\n{new},DSA-2\n{old},DSA-1\n"));
    let v = after(&admin, admin.post("/vulnerabilities/sync/run", json!({}))).await;
    assert_eq!(v["ecosystems"][0]["last_counts"]["stored"], json!(1), "{v}");
    assert_eq!(until().await.as_deref(), Some(new));

    // stored by an earlier version: everything is read once more, although
    // the archive is the one that was read before
    sqlx::query("UPDATE osv_ecosystems SET changed_until = '9999-01-01T00:00:00Z'").execute(&srv.state.db).await.unwrap();
    sqlx::query("DELETE FROM vulnerability_advisories").execute(&srv.state.db).await.unwrap();
    mirror.asked();
    let v = after(&admin, admin.post("/vulnerabilities/sync/run", json!({}))).await;
    assert_eq!(v["ecosystems"][0]["last_counts"]["stored"], json!(1), "{v}");
    assert!(mirror.asked().iter().any(|p| p.ends_with("all.zip")));
    assert_eq!(until().await.as_deref(), Some(new));
    srv.stop().await;
}

/// The import and a matching report meet: whoever stores a finding first, the
/// import counts it and the report does not mark it as fixed.
#[tokio::test]
async fn import_and_report_at_the_same_moment() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let a = computer(&srv, &admin, "race", ("TestOS", "1"), "3.0.9-1").await;
    let st = &srv.state;
    let mut conn = st.db_work.acquire().await.unwrap();
    let before: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("SELECT clock_timestamp()").fetch_one(&mut *conn).await.unwrap();
    let (list, _) = vuln::import(&mut conn, advisory("DSA-R", "2026-01-01T00:00:00Z", "Debian:12", "openssl", "3.0.11-1")).await.unwrap();
    // the report is evaluated between the commit of the import and its matching
    assert_eq!(vuln::match_agent(st, a.id, None).await.unwrap(), 1);
    assert_eq!(vuln::match_imported(st, list.clone(), before).await.unwrap(), 1, "counted although the report was first");

    // a report that read the advisories before the import finds nothing ...
    vuln::mark_fixed(&mut conn, a.id, &HashSet::new(), before).await.unwrap();
    assert_eq!(findings(&admin, &a, "open").await, ["DSA-R"], "... and must not undo the finding");
    let later: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("SELECT clock_timestamp()").fetch_one(&mut *conn).await.unwrap();
    assert_eq!(vuln::match_imported(st, list, later).await.unwrap(), 0, "nothing new since then");
    let later: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("SELECT clock_timestamp()").fetch_one(&mut *conn).await.unwrap();
    vuln::mark_fixed(&mut conn, a.id, &HashSet::new(), later).await.unwrap();
    assert_eq!(findings(&admin, &a, "fixed").await, ["DSA-R"]);
    drop(conn);
    srv.stop().await;
}
