//! Audit chain, WebSocket hub, rate limiting, HTTPS + security headers,
//! UI hosting, health, secrets at rest.

use std::time::Duration;

use futures::StreamExt;
use ilios_server::bus::DomainEvent;
use reqwest::StatusCode;
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use uuid::Uuid;

use crate::common::{ADMIN_PASS, ADMIN_USER, Client};
use crate::server;

#[tokio::test]
async fn health_setup_and_pki_endpoints() {
    let Some(srv) = server!() else { return };
    let c = srv.client();
    let (s, h) = c.get("/health").await;
    assert_eq!((s, h["status"].clone()), (StatusCode::OK, json!("ok")));
    assert_eq!(c.get("/health/ready").await.0, StatusCode::OK);
    let (s, ca) = c.get("/pki/ca").await;
    assert_eq!(s, StatusCode::OK);
    assert!(ca["ca_pem"].as_str().unwrap().contains("BEGIN CERTIFICATE"));
    assert_eq!(ca["fingerprint_sha256"], json!(srv.state.pki.ca_fingerprint()));
    // private keys are stored encrypted
    let rows: Vec<Vec<u8>> = sqlx::query_scalar("SELECT private_enc FROM pki_authorities").fetch_all(&srv.state.db).await.unwrap();
    assert_eq!(rows.len(), 2);
    for r in rows {
        assert!(!String::from_utf8_lossy(&r).contains("PRIVATE KEY"));
    }
    let key_file = std::fs::read(srv.state.config.server.data_dir.join("tls").join("server.key.enc")).unwrap();
    assert!(!String::from_utf8_lossy(&key_file).contains("PRIVATE KEY"));
    srv.stop().await;
}

#[tokio::test]
async fn audit_chain_verifies_and_detects_tampering() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    for n in ["a", "b", "c"] {
        admin.post("/systems", json!({ "name": n })).await;
    }
    // failed validation of a state-changing call is audited by the middleware
    admin.post("/systems", json!({ "name": "" })).await;
    let (s, v) = admin.get("/audit/verify").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["ok"], json!(true), "{v}");
    let n = v["entries"].as_i64().unwrap();
    assert!(n >= 6, "{v}");
    let (_, list) = admin.get("/audit?action=system&limit=2").await;
    assert_eq!(list["items"].as_array().unwrap().len(), 2);
    assert_eq!(list["total"], json!(3), "{list}");
    let (_, fails) = admin.get("/audit?outcome=failure").await;
    assert!(fails["items"].as_array().unwrap().iter().any(|i| i["action"].as_str().unwrap().starts_with("http.post")), "{fails}");

    let victim: i64 = sqlx::query_scalar("SELECT id FROM audit_log WHERE action = 'system.create' ORDER BY id LIMIT 1 OFFSET 1")
        .fetch_one(&srv.state.db)
        .await
        .unwrap();
    sqlx::query("UPDATE audit_log SET details = '{\"name\":\"forged\"}' WHERE id = $1").bind(victim).execute(&srv.state.db).await.unwrap();
    let (_, v) = admin.get("/audit/verify").await;
    assert_eq!((v["ok"].clone(), v["first_broken_id"].clone()), (json!(false), json!(victim)), "{v}");

    // deleting an entry in the middle is detected as well
    let Some(srv2) = server!() else { return };
    let a2 = srv2.admin().await;
    for n in ["x", "y"] {
        a2.post("/systems", json!({ "name": n })).await;
    }
    let mid: i64 = sqlx::query_scalar("SELECT id FROM audit_log ORDER BY id LIMIT 1 OFFSET 1").fetch_one(&srv2.state.db).await.unwrap();
    sqlx::query("DELETE FROM audit_log WHERE id = $1").bind(mid).execute(&srv2.state.db).await.unwrap();
    assert_eq!(a2.get("/audit/verify").await.1["ok"], json!(false));
    srv2.stop().await;
    srv.stop().await;
}

/// What a database writer without the master key can do: recompute the whole
/// chain with plain SHA-256, i.e. the hash of releases before the keyed chain
/// (written independently of the server code on purpose).
async fn rechain_with_sha256(db: &sqlx::PgPool) {
    use sha2::{Digest, Sha256};
    use sqlx::Row;
    let rows = sqlx::query(
        "SELECT id, ts, actor_type, actor_id, actor_name, action, target_type, target_id, outcome, ip, details FROM audit_log ORDER BY id",
    )
    .fetch_all(db)
    .await
    .unwrap();
    let mut prev: Option<Vec<u8>> = None;
    for r in rows {
        let ts: chrono::DateTime<chrono::Utc> = r.get("ts");
        let doc = json!({
            "ts": ts.to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
            "actor_type": r.get::<String, _>("actor_type"),
            "actor_id": r.get::<Option<String>, _>("actor_id"),
            "actor_name": r.get::<String, _>("actor_name"),
            "action": r.get::<String, _>("action"),
            "target_type": r.get::<Option<String>, _>("target_type"),
            "target_id": r.get::<Option<String>, _>("target_id"),
            "outcome": r.get::<String, _>("outcome"),
            "ip": r.get::<Option<String>, _>("ip"),
            "details": r.get::<Value, _>("details"),
        });
        let mut h = Sha256::new();
        if let Some(p) = &prev {
            h.update(p);
        }
        h.update(ilios_server::audit::canonical_json(&doc).as_bytes());
        let hash = h.finalize().to_vec();
        sqlx::query("UPDATE audit_log SET prev_hash = $1, hash = $2 WHERE id = $3")
            .bind(&prev)
            .bind(&hash)
            .bind(r.get::<i64, _>("id"))
            .execute(db)
            .await
            .unwrap();
        prev = Some(hash);
    }
}

async fn rekey_entries(db: &sqlx::PgPool) -> Vec<(String, Value)> {
    sqlx::query_as("SELECT outcome, details FROM audit_log WHERE action = 'audit.chain_rekeyed' ORDER BY id").fetch_all(db).await.unwrap()
}

/// Turn a running server's (keyed) chain into the pre-upgrade state: stop it,
/// recompute the chain with plain SHA-256, remove the marker file, and let
/// `tamper` change the legacy rows before the upgraded server starts again.
async fn as_legacy_install(srv: crate::common::TestServer, tamper: Option<i64>) -> (crate::common::TestServer, i64) {
    let halted = srv.halt().await;
    let marker = halted.data_dir().join(ilios_server::audit::KEYED_MARKER_FILE);
    assert!(marker.exists(), "a fresh install marks its chain as keyed");
    let db = sqlx::PgPool::connect(&halted.db.url).await.unwrap();
    rechain_with_sha256(&db).await;
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_log").fetch_one(&db).await.unwrap();
    if let Some(id) = tamper {
        sqlx::query("UPDATE audit_log SET actor_name = 'someone-else' WHERE id = $1").bind(id).execute(&db).await.unwrap();
    }
    db.close().await;
    std::fs::remove_file(&marker).unwrap();
    (halted.start().await, rows)
}

/// `ilios-server admin ...` appends to the keyed chain with the server's key
/// (from the data directory); without that key it refuses to run instead of
/// creating a new one.
#[tokio::test]
async fn admin_cli_appends_keyed_audit_entries() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    let scratch = tempfile::tempdir().unwrap();
    let cli = |cfg: ilios_server::Config, args: &'static [&'static str]| {
        let path = scratch.path().join("cli.toml");
        std::fs::write(&path, toml::to_string(&cfg).unwrap()).unwrap();
        async move {
            let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_ilios-server"))
                .arg("--config")
                .arg(&path)
                .args(args)
                .env_remove("ILIOS_CONFIG")
                .env_remove("ILIOS_MASTER_KEY")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            use tokio::io::AsyncWriteExt;
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(b"Cli-Created-Pass-2024\n").await.unwrap();
            drop(stdin);
            let out = child.wait_with_output().await.unwrap();
            (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stderr).into_owned())
        }
    };
    let cfg = crate::common::test_config(&srv.db.url, srv.dir.path());
    let (code, err) = cli(cfg.clone(), &["admin", "create-user", "--username", "clara", "--role", "viewer"]).await;
    assert_eq!(code, 0, "{err}");
    let (_, v) = admin.get("/audit/verify").await;
    assert_eq!(v["ok"], json!(true), "the CLI entry is keyed with the server's key: {v}");
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'user.create' AND actor_name LIKE 'cli@%'")
        .fetch_one(&srv.state.db)
        .await
        .unwrap();
    assert_eq!(n, 1);

    // another data directory has no master key: refused, nothing written
    let mut other = cfg.clone();
    other.server.data_dir = scratch.path().join("elsewhere");
    let (code, err) = cli(other, &["admin", "create-user", "--username", "carl", "--role", "viewer"]).await;
    assert_ne!(code, 0);
    assert!(err.contains("master.key"), "{err}");
    assert!(!scratch.path().join("elsewhere").join("master.key").exists(), "no new key is generated");
    assert_eq!(admin.get("/audit/verify").await.1["ok"], json!(true));
    srv.stop().await;
}

/// The chain is keyed: an attacker who rewrites every row with a correctly
/// recomputed plain SHA-256 chain is detected (an edited row is detected by
/// `audit_chain_verifies_and_detects_tampering`).
#[tokio::test]
async fn audit_chain_is_keyed() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    for n in ["k1", "k2"] {
        admin.post("/systems", json!({ "name": n })).await;
    }
    assert_eq!(admin.get("/audit/verify").await.1["ok"], json!(true));
    let first: i64 = sqlx::query_scalar("SELECT min(id) FROM audit_log").fetch_one(&srv.state.db).await.unwrap();
    rechain_with_sha256(&srv.state.db).await;
    let (_, v) = admin.get("/audit/verify").await;
    assert_eq!((v["ok"].clone(), v["first_broken_id"].clone()), (json!(false), json!(first)), "{v}");
    srv.stop().await;
}

/// Upgrade path: a legacy (plain SHA-256) chain is re-sealed with the audit
/// key once at startup, verifies afterwards, and the re-seal is recorded
/// exactly once, also after more restarts and after the marker file is lost.
#[tokio::test]
async fn legacy_audit_chain_is_resealed_once() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    for n in ["l1", "l2", "l3"] {
        admin.post("/systems", json!({ "name": n })).await;
    }
    let (srv, rows) = as_legacy_install(srv, None).await;
    let marker = srv.dir.path().join("data").join(ilios_server::audit::KEYED_MARKER_FILE);
    assert!(marker.exists(), "marker written after the re-seal");
    let entries = rekey_entries(&srv.state.db).await;
    assert_eq!(entries.len(), 1, "{entries:?}");
    let (outcome, d) = &entries[0];
    assert_eq!(outcome, "success");
    assert_eq!((d["resealed_rows"].clone(), d["legacy_chain_verified"].clone()), (json!(rows), json!(true)), "{d}");
    assert_eq!(d["legacy_first_broken_id"], Value::Null);
    let c = srv.client();
    c.login(ADMIN_USER, ADMIN_PASS).await;
    let (_, v) = c.get("/audit/verify").await;
    assert_eq!(v["ok"], json!(true), "{v}");
    assert!(v["entries"].as_i64().unwrap() > rows, "{v}");

    // two more restarts: no second re-seal
    let srv = srv.restart().await.restart().await;
    assert_eq!(rekey_entries(&srv.state.db).await.len(), 1);
    // a lost marker file is restored from the keyed rows, still without a re-seal
    std::fs::remove_file(&marker).unwrap();
    let srv = srv.restart().await;
    assert!(marker.exists());
    assert_eq!(rekey_entries(&srv.state.db).await.len(), 1);
    let c = srv.client();
    c.login(ADMIN_USER, ADMIN_PASS).await;
    assert_eq!(c.get("/audit/verify").await.1["ok"], json!(true));
    srv.stop().await;
}

/// A legacy chain that was tampered with before the upgrade is re-sealed, but
/// the re-seal entry records that the legacy chain did not verify and where.
#[tokio::test]
async fn tampered_legacy_audit_chain_is_reported_by_the_reseal() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    for n in ["t1", "t2", "t3"] {
        admin.post("/systems", json!({ "name": n })).await;
    }
    let victim: i64 = sqlx::query_scalar("SELECT id FROM audit_log WHERE action = 'system.create' ORDER BY id LIMIT 1 OFFSET 1")
        .fetch_one(&srv.state.db)
        .await
        .unwrap();
    let (srv, _) = as_legacy_install(srv, Some(victim)).await;
    let entries = rekey_entries(&srv.state.db).await;
    assert_eq!(entries.len(), 1, "{entries:?}");
    let (outcome, d) = &entries[0];
    assert_eq!(outcome, "failure");
    assert_eq!((d["legacy_chain_verified"].clone(), d["legacy_first_broken_id"].clone()), (json!(false), json!(victim)), "{d}");
    let c = srv.client();
    c.login(ADMIN_USER, ADMIN_PASS).await;
    assert_eq!(c.get("/audit/verify").await.1["ok"], json!(true), "the re-sealed chain itself verifies");
    srv.stop().await;
}

async fn next_frame<S>(ws: &mut S) -> Value
where
    S: futures::Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    loop {
        let m = tokio::time::timeout(Duration::from_secs(10), ws.next()).await.expect("frame in time").expect("open").expect("ok");
        if let Message::Text(t) = m {
            let v: Value = serde_json::from_str(&t).unwrap();
            if v["type"] != "ping" {
                return v;
            }
        }
    }
}

#[tokio::test]
async fn websocket_ticket_cookie_and_permission_filter() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    let ws_base = format!("ws://{}/api/v1/ws", srv.http);

    // without credentials
    assert!(tokio_tungstenite::connect_async(ws_base.as_str()).await.is_err());

    // ticket for a token restricted to agents:read
    let (_, t) = admin.post("/auth/tokens", json!({ "name": "ws", "scopes": ["agents:read"] })).await;
    let tc = Client::new(&srv.base);
    tc.set_bearer(Some(t["token"].as_str().unwrap().to_string()));
    let (s, tk) = tc.post("/auth/ws-ticket", json!({})).await;
    assert_eq!(s, StatusCode::OK, "{tk}");
    let ticket = tk["ticket"].as_str().unwrap().to_string();
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("{ws_base}?ticket={ticket}")).await.expect("ticket accepted");
    assert_eq!(next_frame(&mut ws).await["type"], "hello");
    // tickets are single-use
    assert!(tokio_tungstenite::connect_async(format!("{ws_base}?ticket={ticket}")).await.is_err());

    let agent = Uuid::now_v7();
    srv.state.bus.publish(DomainEvent::EventsIngested {
        system_id: Uuid::now_v7(),
        agent_id: agent,
        count: 3,
        max_severity: ilios_core::Severity::Low,
    });
    srv.state.bus.publish(DomainEvent::AgentUpdated { agent_id: agent });
    let f = next_frame(&mut ws).await;
    assert_eq!(f["type"], "agent_updated", "events_ingested must be filtered (no events:read): {f}");
    assert_eq!(f["data"]["agent_id"], json!(agent.to_string()));
    assert!(f["ts"].is_string());
    ws.close(None).await.ok();

    // cookie authentication, same origin
    let mut req = ws_base.as_str().into_client_request().unwrap();
    req.headers_mut().insert("cookie", format!("ilios_session={}", admin.cookie().unwrap()).parse().unwrap());
    req.headers_mut().insert("origin", format!("http://{}", srv.http).parse().unwrap());
    let (mut ws2, _) = tokio_tungstenite::connect_async(req).await.expect("cookie accepted");
    assert_eq!(next_frame(&mut ws2).await["type"], "hello");
    srv.state.bus.publish(DomainEvent::EventsIngested {
        system_id: Uuid::now_v7(),
        agent_id: agent,
        count: 1,
        max_severity: ilios_core::Severity::Info,
    });
    let f = next_frame(&mut ws2).await;
    assert_eq!((f["type"].clone(), f["data"]["count"].clone()), (json!("events_ingested"), json!(1)), "{f}");

    // cross-origin cookie upgrade is refused
    let mut bad = ws_base.as_str().into_client_request().unwrap();
    bad.headers_mut().insert("cookie", format!("ilios_session={}", admin.cookie().unwrap()).parse().unwrap());
    bad.headers_mut().insert("origin", "https://evil.example".parse().unwrap());
    assert!(tokio_tungstenite::connect_async(bad).await.is_err());
    srv.stop().await;
}

#[tokio::test]
async fn rate_limits() {
    let Some(srv) = server!(|c| {
        c.security.auth_rate_limit_per_minute = 3;
        c.security.rate_limit_per_minute = 1000;
    }) else {
        return;
    };
    let c = srv.client();
    let mut limited = None;
    for _ in 0..6 {
        let (s, b, h) =
            c.send(c.request(reqwest::Method::POST, "/auth/login").json(&json!({ "username": "x", "password": "yyyyyyyyyy" }))).await;
        if s == StatusCode::TOO_MANY_REQUESTS {
            limited = Some((b, h));
            break;
        }
    }
    let (b, h) = limited.expect("login is rate limited");
    assert_eq!(b["error"]["code"], "rate_limited");
    assert!(h.get("retry-after").is_some());
    // the general API limit is separate
    assert_eq!(c.get("/health").await.0, StatusCode::OK);

    let Some(srv2) = server!(|c| c.security.rate_limit_per_minute = 5) else { return };
    let c2 = srv2.client();
    let mut codes = Vec::new();
    for _ in 0..10 {
        codes.push(c2.get("/health").await.0);
    }
    assert!(codes.contains(&StatusCode::TOO_MANY_REQUESTS), "{codes:?}");
    srv2.stop().await;
    srv.stop().await;
}

#[tokio::test]
async fn https_internal_tls_and_security_headers() {
    let Some(srv) = server!(|c| c.http.tls = ilios_server::config::HttpTls::Internal) else { return };
    assert!(srv.tls);
    let http = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(srv.grpc_ca_pem().as_bytes()).unwrap())
        .resolve("localhost", srv.http)
        .build()
        .unwrap();
    let base = format!("https://localhost:{}/api/v1", srv.http.port());
    let c = Client::with_http(&base, http);
    let (s, _, h) = c.send(c.request(reqwest::Method::GET, "/health")).await;
    assert_eq!(s, StatusCode::OK);
    assert!(h.get("strict-transport-security").is_some());
    assert_eq!(h.get("x-content-type-options").unwrap(), "nosniff");
    assert_eq!(h.get("x-frame-options").unwrap(), "DENY");
    assert!(h.get("content-security-policy").unwrap().to_str().unwrap().contains("frame-ancestors 'none'"));
    assert_eq!(h.get("referrer-policy").unwrap(), "no-referrer");
    assert_eq!(h.get("cache-control").unwrap(), "no-store");
    assert!(h.get("access-control-allow-origin").is_none(), "no CORS");
    let (s, _) = c.post("/setup", json!({ "username": ADMIN_USER, "password": ADMIN_PASS })).await;
    assert_eq!(s, StatusCode::CREATED);
    let (_, _, h) =
        c.send(c.request(reqwest::Method::POST, "/auth/login").json(&json!({ "username": ADMIN_USER, "password": ADMIN_PASS }))).await;
    assert!(h.get("set-cookie").unwrap().to_str().unwrap().contains("Secure"));
    // plain HTTP to the TLS port fails
    assert!(reqwest::get(format!("http://{}/api/v1/health", srv.http)).await.is_err());
    // body limit
    let big = "x".repeat(3 * 1024 * 1024);
    let (s, _) = c.post("/systems", json!({ "name": big })).await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
    srv.stop().await;
}

#[tokio::test]
async fn ui_hosting_and_spa_fallback() {
    // no UI directory → placeholder page, API still works
    let Some(srv) = server!() else { return };
    let root = format!("http://{}", srv.http);
    let r = reqwest::get(format!("{root}/")).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert!(r.text().await.unwrap().contains("UI not built"));
    assert_eq!(reqwest::get(format!("{root}/api/v1/health")).await.unwrap().status(), StatusCode::OK);
    srv.stop().await;

    let ui = tempfile::tempdir().unwrap();
    std::fs::write(ui.path().join("index.html"), "<!doctype html><title>ILIOS UI</title>").unwrap();
    std::fs::create_dir_all(ui.path().join("assets")).unwrap();
    std::fs::write(ui.path().join("assets").join("app-123.js"), "console.log(1)").unwrap();
    let dir = ui.path().to_string_lossy().into_owned();
    let Some(srv) = server!(move |c| c.http.static_dir = dir) else { return };
    let root = format!("http://{}", srv.http);
    let r = reqwest::get(format!("{root}/incidents/42")).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.headers().get("cache-control").unwrap(), "no-cache");
    assert!(r.text().await.unwrap().contains("ILIOS UI"), "SPA history fallback");
    let r = reqwest::get(format!("{root}/assets/app-123.js")).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert!(r.headers().get("cache-control").unwrap().to_str().unwrap().contains("immutable"));
    assert_eq!(reqwest::get(format!("{root}/assets/missing.js")).await.unwrap().status(), StatusCode::NOT_FOUND);
    // /api/* never falls back to the SPA
    let r = reqwest::get(format!("{root}/api/v1/does-not-exist")).await.unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    assert!(r.text().await.unwrap().is_empty());
    assert_eq!(reqwest::get(format!("{root}/api/v2/x")).await.unwrap().status(), StatusCode::NOT_FOUND);
    srv.stop().await;
}

/// The probes used by the Dockerfile HEALTHCHECK and the install/upgrade
/// scripts (`/health/ready` at the root) are real health checks, not the
/// SPA fallback, and can fail.
#[tokio::test]
async fn root_health_probes_are_not_the_spa() {
    let ui = tempfile::tempdir().unwrap();
    std::fs::write(ui.path().join("index.html"), "<!doctype html><title>ILIOS UI</title>").unwrap();
    let dir = ui.path().to_string_lossy().into_owned();
    let Some(srv) = server!(move |c| c.http.static_dir = dir) else { return };
    let root = format!("http://{}", srv.http);
    let audit_count = || async { sqlx::query_scalar::<_, i64>("SELECT count(*) FROM audit_log").fetch_one(&srv.state.db).await.unwrap() };
    let before = audit_count().await;

    // no session, no cookie: plain requests
    for path in ["/health", "/health/ready", "/api/v1/health", "/api/v1/health/ready"] {
        let r = reqwest::get(format!("{root}{path}")).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK, "{path}");
        assert!(r.headers().get("content-type").unwrap().to_str().unwrap().starts_with("application/json"), "{path}");
        assert_eq!(r.headers().get("cache-control").unwrap(), "no-store", "{path}");
        let b: Value = r.json().await.unwrap();
        assert_eq!(b["status"], "ok", "{path}: {b}");
    }
    let b: Value = reqwest::get(format!("{root}/health/ready")).await.unwrap().json().await.unwrap();
    assert_eq!((b["database"].clone(), b["migrated"].clone()), (json!(true), json!(true)), "{b}");

    // typos and other paths below /health or /api: 404, never index.html
    for path in ["/healthz", "/health/", "/health/readyz", "/health/ready/x", "/api", "/apix", "/api/v1/healthz"] {
        let r = reqwest::get(format!("{root}{path}")).await.unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{path}");
        assert!(!r.text().await.unwrap().contains("ILIOS UI"), "{path} served the SPA");
    }
    // the SPA still serves its own routes
    assert_eq!(reqwest::get(format!("{root}/incidents/42")).await.unwrap().status(), StatusCode::OK);
    // a state-changing method on a root probe is refused and not audited
    let http = reqwest::Client::new();
    assert_eq!(http.post(format!("{root}/health/ready")).send().await.unwrap().status(), StatusCode::METHOD_NOT_ALLOWED);

    // not migrated → 503 with the JSON body, at the root and under /api/v1
    sqlx::query("UPDATE _sqlx_migrations SET success = false WHERE version = (SELECT max(version) FROM _sqlx_migrations)")
        .execute(&srv.state.db)
        .await
        .unwrap();
    // readiness is cached for a moment: probes must not load the database
    tokio::time::sleep(ilios_server::system_status::READY_TTL).await;
    for path in ["/health/ready", "/api/v1/health/ready"] {
        let r = reqwest::get(format!("{root}{path}")).await.unwrap();
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
        let b: Value = r.json().await.unwrap();
        assert_eq!((b["status"].clone(), b["database"].clone(), b["migrated"].clone()), (json!("unavailable"), json!(true), json!(false)));
    }
    sqlx::query("UPDATE _sqlx_migrations SET success = true").execute(&srv.state.db).await.unwrap();
    tokio::time::sleep(ilios_server::system_status::READY_TTL).await;
    assert_eq!(reqwest::get(format!("{root}/health/ready")).await.unwrap().status(), StatusCode::OK);
    assert_eq!(audit_count().await, before, "probes write no audit entries");

    // database unreachable → 503; liveness stays 200
    srv.state.db.close().await;
    tokio::time::sleep(ilios_server::system_status::READY_TTL).await;
    let r = reqwest::get(format!("{root}/health/ready")).await.unwrap();
    assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
    let b: Value = r.json().await.unwrap();
    assert_eq!((b["status"].clone(), b["database"].clone()), (json!("unavailable"), json!(false)), "{b}");
    assert_eq!(reqwest::get(format!("{root}/health")).await.unwrap().status(), StatusCode::OK);
    srv.stop().await;
}

/// Run `ilios-server --config <file> healthcheck`; `(exit code, stdout, stderr)`.
async fn healthcheck_cli(cfg: &ilios_server::Config, dir: &std::path::Path) -> (i32, String, String) {
    let path = dir.join("healthcheck.toml");
    std::fs::write(&path, toml::to_string(cfg).unwrap()).unwrap();
    let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_ilios-server"))
        .arg("--config")
        .arg(&path)
        .args(["healthcheck", "--timeout-secs", "5"])
        .env_remove("ILIOS_CONFIG")
        .output()
        .await
        .unwrap();
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
}

/// `ilios-server healthcheck` against a live server with the internal TLS
/// certificate: ready → 0; a different certificate, an unavailable database
/// or nothing listening → 1 with a one-line reason on stderr.
#[tokio::test]
async fn healthcheck_subcommand() {
    let Some(srv) = server!(|c| c.http.tls = ilios_server::config::HttpTls::Internal) else { return };
    assert!(srv.tls);
    let scratch = tempfile::tempdir().unwrap();
    let mut cfg = crate::common::test_config(&srv.db.url, srv.dir.path());
    cfg.http.tls = ilios_server::config::HttpTls::Internal;
    // the server listens on 127.0.0.1:<port>; the probe maps 0.0.0.0 to loopback
    cfg.http.bind = format!("0.0.0.0:{}", srv.http.port());

    // ready
    assert_eq!(ilios_server::healthcheck::check(&cfg, Duration::from_secs(5)).await, Ok(()));
    let (code, out, err) = healthcheck_cli(&cfg, scratch.path()).await;
    assert_eq!((code, out.trim()), (0, "ready"), "stderr: {err}");

    // a server presenting another certificate is not trusted (no accept-any)
    let other = ilios_pki::CertificateAuthority::generate("other", 30).unwrap();
    let leaf = other.issue_server_cert(&["localhost".into()], 30).unwrap();
    let pem = scratch.path().join("other.crt");
    std::fs::write(&pem, &leaf.cert_pem).unwrap();
    let mut wrong = cfg.clone();
    wrong.http.tls = ilios_server::config::HttpTls::Files;
    wrong.http.cert_file = pem.to_string_lossy().into_owned();
    wrong.http.key_file = pem.to_string_lossy().into_owned();
    let e = ilios_server::healthcheck::check(&wrong, Duration::from_secs(5)).await.unwrap_err();
    assert!(e.contains("TLS handshake"), "{e}");
    let (code, _, err) = healthcheck_cli(&wrong, scratch.path()).await;
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("TLS handshake"), "{err}");

    // database unavailable → 503 → exit 1 with the reason
    srv.state.db.close().await;
    // readiness is cached for a moment: probes must not load the database
    tokio::time::sleep(ilios_server::system_status::READY_TTL).await;
    let (code, out, err) = healthcheck_cli(&cfg, scratch.path()).await;
    assert_eq!(code, 1, "stdout: {out}");
    assert_eq!(err.trim().lines().count(), 1, "one line: {err}");
    assert!(err.contains("HTTP 503") && err.contains("database=false"), "{err}");

    // nothing listening → exit 1 (the server's data dir goes away with it:
    // keep a copy of its certificate)
    let addr = srv.http;
    let crt = scratch.path().join("server.crt");
    std::fs::copy(srv.dir.path().join("data").join("tls").join("server.crt"), &crt).unwrap();
    let mut gone = cfg.clone();
    gone.http.tls = ilios_server::config::HttpTls::Files;
    gone.http.cert_file = crt.to_string_lossy().into_owned();
    gone.http.key_file = crt.to_string_lossy().into_owned();
    srv.stop().await;
    let (code, _, err) = healthcheck_cli(&gone, scratch.path()).await;
    assert_eq!(code, 1);
    assert_eq!(err.trim().lines().count(), 1, "one line: {err}");
    assert!(err.contains("cannot connect") && err.contains(&addr.port().to_string()), "{err}");
}

#[tokio::test]
async fn settings_registry() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    let (s, all) = admin.get("/settings").await;
    assert_eq!(s, StatusCode::OK);
    for k in ["retention.events_days", "security.require_mfa_for_admins", "agents.offline_after_secs"] {
        let e = &all[k];
        assert!(e.get("value").is_some() && e.get("default").is_some() && e["description"].is_string(), "{k}: {e}");
    }
    let (s, b) = admin.put("/settings/retention.events_days", json!({ "value": 0 })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
    let (s, b) = admin.put("/settings/retention.events_days", json!({ "value": "x" })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
    let (s, b) = admin.put("/settings/retention.events_days", json!({ "value": 14 })).await;
    assert_eq!((s, b["value"].clone()), (StatusCode::OK, json!(14)), "{b}");
    assert_eq!(srv.state.settings.get_i64("retention.events_days"), 14);
    assert_eq!(admin.put("/settings/no.such.key", json!({ "value": 1 })).await.0, StatusCode::NOT_FOUND);
    let (_, au) = admin.get("/audit?action=settings.update").await;
    assert_eq!(au["items"][0]["details"]["new"], json!(14));
    srv.stop().await;
}
