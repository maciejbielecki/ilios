//! Scheduled threat lists: download from an in-process HTTP server, storage,
//! protection against broken answers, matching, permissions and status.

mod pipeline_common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode as Status};
use axum::response::IntoResponse;
use pipeline_common::*;
use reqwest::StatusCode;
use serde_json::{Value, json};

/// Path and If-None-Match.
type Seen = (String, Option<String>);

/// A list server whose answer the test changes.
#[derive(Clone)]
struct ListServer {
    body: Arc<Mutex<(u16, String)>>,
    /// Every request.
    seen: Arc<Mutex<Vec<Seen>>>,
    full_answers: Arc<AtomicUsize>,
    base: String,
}

impl ListServer {
    async fn start(body: &str) -> ListServer {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let s = ListServer {
            body: Arc::new(Mutex::new((200, body.to_string()))),
            seen: Default::default(),
            full_answers: Default::default(),
            base: format!("http://{}", l.local_addr().unwrap()),
        };
        let app = Router::new().fallback(answer).with_state(s.clone());
        tokio::spawn(async move { axum::serve(l, app).await });
        s
    }

    fn set(&self, status: u16, body: &str) {
        *self.body.lock().unwrap() = (status, body.to_string());
    }
}

async fn answer(State(s): State<ListServer>, uri: axum::http::Uri, h: HeaderMap) -> impl IntoResponse {
    let inm = h.get("if-none-match").and_then(|v| v.to_str().ok()).map(str::to_string);
    s.seen.lock().unwrap().push((uri.path().to_string(), inm.clone()));
    let (status, body) = s.body.lock().unwrap().clone();
    let etag = format!("\"{}\"", ilios_server::crypto::sha256_hex(body.as_bytes()));
    if inm.as_deref() == Some(&etag) {
        return Status::NOT_MODIFIED.into_response();
    }
    s.full_answers.fetch_add(1, Ordering::Relaxed);
    (Status::from_u16(status).unwrap(), [("etag", etag)], body).into_response()
}

/// Run the list now and wait until that attempt is over.
async fn run(c: &Client, id: &str, body: Value) -> Value {
    let (_, before) = c.get(&format!("/threat-lists/{id}")).await;
    let (s, b) = c.post(&format!("/threat-lists/{id}/run"), body).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{b}");
    settled(c, id, &before["last_attempt_at"]).await
}

async fn settled(c: &Client, id: &str, previous: &Value) -> Value {
    wait_for(60, "the download", || async {
        let (_, l) = c.get(&format!("/threat-lists/{id}")).await;
        let due: chrono::DateTime<chrono::Utc> = serde_json::from_value(l["next_run_at"].clone()).ok()?;
        (l["last_attempt_at"] != *previous && due > chrono::Utc::now()).then_some(l)
    })
    .await
}

fn addresses(n: std::ops::Range<u32>) -> String {
    n.map(|i| format!("{}\n", std::net::Ipv4Addr::from(0x2d00_0000 + i))).collect()
}

#[tokio::test]
async fn a_list_is_downloaded_replaced_and_protected() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let web = ListServer::start(&format!("# test\n{}10.0.0.1\n", addresses(0..20))).await;

    let (s, l) = admin
        .post("/threat-lists", json!({ "name": "Test", "url": format!("{}/{{secret}}/l.txt", web.base), "secret": "s3cr3t", "kind": "ip" }))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{l}");
    let id = l["id"].as_str().unwrap().to_string();
    assert_eq!((l["enabled"].clone(), l["has_secret"].clone(), l["source"].clone()), (json!(false), json!(true), json!("list: Test")));
    assert!(!l.to_string().contains("s3cr3t"), "{l}");
    // off = nothing is contacted, and the status does not mention it
    let (s, b) = admin.post(&format!("/threat-lists/{id}/run"), json!({})).await;
    assert_eq!((s, b["error"]["code"].clone()), (StatusCode::CONFLICT, json!("list_disabled")));
    assert!(web.seen.lock().unwrap().is_empty());
    assert!(ilios_server::intake::components(&srv.state).await.is_empty());
    // the stored secret does not follow the list to another port or to another scheme
    for url in ["http://127.0.0.1:9/{secret}".to_string(), format!("{}/{{secret}}/l.txt", web.base.replace("http://", "https://"))] {
        let (s, b) = admin.patch(&format!("/threat-lists/{id}"), json!({ "url": url })).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{url}: {b}");
    }

    let (s, _) = admin.patch(&format!("/threat-lists/{id}"), json!({ "enabled": true })).await;
    assert_eq!(s, StatusCode::OK);
    let l = settled(&admin, &id, &Value::Null).await;
    assert_eq!((l["last_result"].clone(), l["entries"].clone(), l["active"].clone()), (json!("ok"), json!(20), json!(true)), "{l}");
    assert_eq!(l["last_counts"], json!({ "added": 20, "removed": 0, "invalid": 0, "excluded": 1 }));
    assert_eq!(web.seen.lock().unwrap()[0].0, "/s3cr3t/l.txt");

    // the entries are matched like any other indicator
    let mut a = enroll(&srv, &admin, None, "ti-01").await;
    a.send(&[connection("45.0.0.5")]).await;
    let hit = |ip: &'static str| {
        let admin = &admin;
        async move {
            let (_, d) = admin.get("/detections?source=threat_intel").await;
            d["items"].as_array().unwrap().iter().any(|d| d.to_string().contains(ip)).then_some(())
        }
    };
    wait_for(20, "a detection", || hit("45.0.0.5")).await;

    // one entry is switched off by hand; it cannot be deleted
    let (_, i) = admin.get("/threat-indicators?q=45.0.0.7").await;
    let entry = format!("/threat-indicators/{}", i["items"][0]["id"].as_str().unwrap());
    assert_eq!((i["items"][0]["list_id"].clone(), i["items"][0]["expires_at"].is_string()), (json!(id), true), "{i}");
    let (s, b) = admin.delete(&entry).await;
    assert_eq!((s, b["error"]["code"].clone()), (StatusCode::CONFLICT, json!("managed_by_list")));
    assert_eq!(admin.patch(&entry, json!({ "enabled": false })).await.0, StatusCode::OK);

    // not modified: nothing is transferred
    let full = web.full_answers.load(Ordering::Relaxed);
    let l = run(&admin, &id, json!({})).await;
    assert_eq!(l["last_result"], json!("unchanged"), "{l}");
    assert_eq!(web.full_answers.load(Ordering::Relaxed), full);

    // four values leave the list, five are new; the switched-off one stays off
    web.set(200, &addresses(4..25));
    let l = run(&admin, &id, json!({})).await;
    assert_eq!(
        (l["entries"].clone(), l["last_counts"]["added"].clone(), l["last_counts"]["removed"].clone()),
        (json!(21), json!(5), json!(4))
    );
    assert_eq!(admin.get(&entry).await.1["enabled"], json!(false));
    assert_eq!(admin.get("/threat-indicators?q=45.0.0.1").await.1["total"], json!(10), "45.0.0.10 to 19, no longer 45.0.0.1");

    // empty, broken and shrunken answers do not touch it
    for (status, body, error) in [
        (200, String::new(), "no usable entry"),
        (200, "<html>\n<body>Sorry</body>\n</html>".into(), "no usable entry"),
        (500, addresses(0..20), "HTTP status 500"),
        (200, format!("{}{}", addresses(0..3), "text\n".repeat(20)), "most lines"),
        (200, addresses(4..10), "shrank from 21 to 6"),
    ] {
        web.set(status, &body);
        let l = run(&admin, &id, json!({})).await;
        assert!(l["last_error"].as_str().unwrap().contains(error), "{l}");
        assert!(!l["last_error"].as_str().unwrap().contains("s3cr3t"), "{l}");
        assert_eq!((l["entries"].clone(), l["active"].clone()), (json!(21), json!(true)), "{l}");
    }
    let c = ilios_server::intake::components(&srv.state).await;
    let c = serde_json::to_value(&c).unwrap();
    assert_eq!((c[0]["id"].clone(), c[0]["state"].clone()), (json!("downloads"), json!("warning")), "{c}");
    assert!(c[0]["detail"].as_str().unwrap().contains("Test: the list shrank"), "{c}");

    // a person agrees to the shorter list, once
    let l = run(&admin, &id, json!({ "accept_shrink": true })).await;
    assert_eq!((l["last_result"].clone(), l["entries"].clone(), l["failures"].clone()), (json!("ok"), json!(6), json!(0)), "{l}");
    let accepting: bool = sqlx::query_scalar("SELECT accept_shrink FROM threat_lists").fetch_one(&srv.state.db).await.unwrap();
    assert!(!accepting);

    // off: not matched any more; deleted: gone, other indicators stay
    let loaded = || async { admin.get("/pipeline/stats").await.1["threat_indicators"]["loaded"].clone() };
    assert_eq!(admin.post("/threat-indicators", json!({ "kind": "ip", "value": "45.0.0.5" })).await.0, StatusCode::CREATED);
    wait_for(10, "six indicators", || async { (loaded().await == json!(6)).then_some(()) }).await; // 5 enabled + 1 by hand
    assert_eq!(admin.patch(&format!("/threat-lists/{id}"), json!({ "enabled": false })).await.0, StatusCode::OK);
    wait_for(10, "one indicator", || async { (loaded().await == json!(1)).then_some(()) }).await;
    assert_eq!(admin.delete(&format!("/threat-lists/{id}")).await.0, StatusCode::NO_CONTENT);
    assert_eq!(admin.get("/threat-indicators").await.1["total"], json!(1));
    let actions = audit_actions(&srv).await;
    for a in ["threat_list.create", "threat_list.update", "threat_list.run", "threat_list.sync", "threat_list.delete"] {
        assert!(actions.iter().any(|x| x == a), "{a} in {actions:?}");
    }
    srv.stop().await;
}

#[tokio::test]
async fn validation_permissions_preview_and_expiry() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let web = ListServer::start("first,host\n1,https://bad.example.net/x\n2,evil.example.com\n3,printer.lan\n").await;
    let ok = json!({ "name": "D", "url": format!("{}/d.csv", web.base), "kind": "domain", "format": "csv", "csv_column": 2 });
    for (field, value) in [
        ("url", json!("ftp://example.net/x")),
        ("url", json!("http://169.254.169.254/{secret}")),
        ("secret", json!("a b")),
        ("kind", json!("md5")),
        ("format", json!("xml")),
        ("csv_column", json!(0)),
        ("interval_hours", json!(0)),
        ("max_entries", json!(5_000_000)),
        ("name", json!(" ")),
    ] {
        let mut b = ok.clone();
        b[field] = value;
        let (s, r) = admin.post("/threat-lists", b).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{field}: {r}");
        assert!(r["error"]["details"]["fields"].get(field).is_some() || field == "secret", "{field}: {r}");
    }

    let mut body = ok.clone();
    body.as_object_mut().unwrap().remove("name");
    let (s, p) = admin.post("/threat-lists/preview", body.clone()).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    assert_eq!(
        (p["ok"].clone(), p["entries"].clone(), p["invalid"].clone(), p["excluded"].clone()),
        (json!(true), json!(2), json!(0), json!(2)),
        "{p}"
    );
    body["url"] = json!("http://169.254.169.254/latest");
    let (_, p) = admin.post("/threat-lists/preview", body).await;
    assert!(p["ok"] == json!(false) && p["error"].as_str().unwrap().contains("never contacted"), "{p}");
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM threat_indicators").fetch_one(&srv.state.db).await.unwrap();
    assert_eq!(stored, 0);

    // a script's token cannot choose addresses the server contacts; a viewer does not see them
    let (s, t) = admin.post("/auth/tokens", json!({ "name": "t", "scopes": ["rules:read", "rules:write"] })).await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    let script = srv.client();
    script.set_bearer(t["token"].as_str().map(str::to_string));
    let (s, b) = script.post("/threat-lists", ok.clone()).await;
    assert_eq!((s, b["error"]["code"].clone()), (StatusCode::FORBIDDEN, json!("session_required")), "{b}");
    let mut on = ok.clone();
    on["enabled"] = json!(true);
    let (s, l) = admin.post("/threat-lists", on).await;
    assert_eq!(s, StatusCode::CREATED, "{l}");
    let id = l["id"].as_str().unwrap().to_string();
    assert_eq!(admin.post("/threat-lists", ok).await.0, StatusCode::CONFLICT, "the name is taken");
    let viewer = srv.user(&admin, "guest", "viewer").await;
    let (s, v) = viewer.get("/threat-lists").await;
    assert_eq!((s, v["items"][0]["url"].clone()), (StatusCode::OK, Value::Null), "{v}");
    assert_eq!(viewer.post(&format!("/threat-lists/{id}/run"), json!({})).await.0, StatusCode::FORBIDDEN);
    let (_, sug) = viewer.get("/threat-lists/suggestions").await;
    assert!(sug["items"].as_array().unwrap().iter().all(|s| !s["license"].as_str().unwrap().is_empty()), "{sug}");

    // a list that is not refreshed any more fades out
    settled(&admin, &id, &Value::Null).await;
    let loaded = || async { admin.get("/pipeline/stats").await.1["threat_indicators"]["loaded"].clone() };
    wait_for(10, "two indicators", || async { (loaded().await == json!(2)).then_some(()) }).await;
    sqlx::query("UPDATE threat_lists SET valid_until = now() - interval '1 minute'").execute(&srv.state.db).await.unwrap();
    ilios_server::pipeline::rule_store::reload_threat_intel(&srv.state).await.unwrap();
    assert_eq!(loaded().await, json!(0));
    srv.stop().await;
}

/// The size the package promises: 200 000 entries are stored, loaded and
/// matched without slowing the detection down.
#[tokio::test]
async fn two_hundred_thousand_entries() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let web = ListServer::start(&addresses(0..200_000)).await;
    let mut a = enroll(&srv, &admin, None, "many-01").await;

    let t = Instant::now();
    let body = json!({ "name": "Many", "url": format!("{}/many", web.base), "kind": "ip", "enabled": true });
    let (s, l) = admin.post("/threat-lists", body).await;
    assert_eq!(s, StatusCode::CREATED, "{l}");
    let id = l["id"].as_str().unwrap().to_string();
    let l = settled(&admin, &id, &Value::Null).await;
    assert_eq!(l["entries"], json!(200_000), "{l}");
    wait_for(60, "all indicators loaded", || async {
        (admin.get("/pipeline/stats").await.1["threat_indicators"]["loaded"] == json!(200_000)).then_some(())
    })
    .await;
    let first = t.elapsed();

    // a new version of the list with a tenth of the entries exchanged
    web.set(200, &addresses(20_000..220_000));
    let t = Instant::now();
    let l = run(&admin, &id, json!({})).await;
    assert_eq!(l["last_counts"]["added"], json!(20_000), "{l}");
    let second = t.elapsed();

    let events: Vec<_> = (0..2000).map(|i| connection(&std::net::Ipv4Addr::from(0x2e00_0000u32 + i * 977).to_string())).collect();
    let before = admin.get("/pipeline/stats").await.1["queue"]["events_processed"].as_u64().unwrap();
    let t = Instant::now();
    for c in events.chunks(500) {
        a.send(c).await;
    }
    processed(&admin, before + 2000).await;
    let matching = t.elapsed();
    a.send(&[connection("45.0.200.9")]).await;
    wait_for(20, "a detection", || async { (admin.get("/detections?source=threat_intel").await.1["total"] == json!(1)).then_some(()) })
        .await;
    eprintln!("200000 entries: first import and load {first:?}, update {second:?}, 2000 events through the pipeline {matching:?}");
    assert!(first < Duration::from_secs(60) && second < Duration::from_secs(60) && matching < Duration::from_secs(20));
    srv.stop().await;
}
