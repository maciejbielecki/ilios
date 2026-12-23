//! What a leaked API token, an operator, a hostile client or a database writer
//! must not be able to do (session confirmation, settings guards, connection
//! limits, egress addresses, audit tail, self alerts).

use std::time::{Duration, Instant};

use ilios_proto::EnrollmentClient;
use ilios_proto::v1::*;
use ilios_server::error::ApiError;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tonic::Code;
use uuid::Uuid;

use crate::agent_path::{self, OS};
use crate::common::{ADMIN_PASS, ADMIN_USER, Client, TestDb, TestServer, admin_url, eventually, totp};
use crate::server;

const PW: &str = "Unrelated-Pass-2024";

fn code(b: &Value) -> &str {
    b["error"]["code"].as_str().unwrap_or("")
}

async fn unconfirm(srv: &TestServer, c: &Client) {
    sqlx::query("UPDATE sessions SET confirmed_until = now() - interval '1 second' WHERE token_hash = $1")
        .bind(ilios_server::crypto::sha256(c.cookie().unwrap().as_bytes()).to_vec())
        .execute(&srv.state.db)
        .await
        .unwrap();
}

/// A client with an API token of `owner` (all its permissions unless `body` says otherwise).
async fn token(srv: &TestServer, owner: &Client, body: Value) -> (Client, Value) {
    let (s, b) = owner.post("/auth/tokens", body).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let t = srv.client();
    t.set_bearer(Some(b["token"].as_str().unwrap().into()));
    (t, b["record"].clone())
}

/// The attack: a leaked admin token resets the
/// owner's second factor and password, then logs in.
#[tokio::test]
async fn user_management_needs_a_confirmed_session() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    let me = admin.get("/auth/me").await.1["user"]["id"].as_str().unwrap().to_string();
    let (tok, _) = token(&srv, &admin, json!({ "name": "leaked" })).await;
    let (s, bob) = admin.post("/users", json!({ "username": "bob", "password": PW, "role": "viewer" })).await;
    assert_eq!(s, StatusCode::CREATED, "a fresh login counts as confirmation: {bob}");
    let bob = bob["id"].as_str().unwrap().to_string();
    let new_user = |n: &str| json!({ "username": n, "password": PW, "role": "admin" });
    let calls = |id: &str| {
        vec![
            (Method::POST, "/users".to_string(), Some(new_user("mallory"))),
            (Method::PATCH, format!("/users/{id}"), Some(json!({ "role": "admin" }))),
            (Method::POST, format!("/users/{id}/reset-password"), Some(json!({ "new_password": "Another-Pass-2025" }))),
            (Method::POST, format!("/users/{id}/reset-mfa"), None),
            (Method::DELETE, format!("/users/{id}"), None),
        ]
    };
    for (m, p, b) in calls(&me).into_iter().chain(calls(&bob)) {
        let (s, r) = tok.call(m.clone(), &p, b).await;
        assert_eq!((s, code(&r)), (StatusCode::FORBIDDEN, "session_required"), "{m} {p}: {r}");
    }
    unconfirm(&srv, &admin).await;
    for (m, p, b) in calls(&bob) {
        let (s, r) = admin.call(m.clone(), &p, b).await;
        assert_eq!((s, code(&r)), (StatusCode::FORBIDDEN, "reauth_required"), "{m} {p}: {r}");
        assert_eq!(r["error"]["details"]["code_required"], json!(false), "{r}");
    }
    assert_eq!(admin.get("/users").await.0, StatusCode::OK, "reading needs no confirmation");

    // confirming with a wrong password does not help, with the right one it does
    let (s, r) = admin.post("/auth/confirm", json!({ "password": "wrong-wrong-wrong" })).await;
    assert_eq!((s, code(&r)), (StatusCode::UNAUTHORIZED, "invalid_credentials"), "{r}");
    assert_eq!(code(&admin.post("/users", new_user("carol")).await.1), "reauth_required");
    let (s, r) = tok.post("/auth/confirm", json!({ "password": ADMIN_PASS })).await;
    assert_eq!((s, code(&r)), (StatusCode::FORBIDDEN, "session_required"), "a token cannot confirm: {r}");
    let (s, r) = admin.post("/auth/confirm", json!({ "password": ADMIN_PASS })).await;
    assert_eq!((s, r["ok"].clone()), (StatusCode::OK, json!(true)), "{r}");
    let until: chrono::DateTime<chrono::Utc> = r["confirmed_until"].as_str().unwrap().parse().unwrap();
    let left = (until - chrono::Utc::now()).num_seconds();
    assert!((500..=600).contains(&left), "{left}");
    assert!(admin.get("/auth/me").await.1["confirmed_until"].is_string());
    assert_eq!(admin.post("/users", new_user("carol")).await.0, StatusCode::CREATED);

    // the reset routes are for others
    for (p, b) in [("reset-password", json!({ "new_password": "Another-Pass-2025" })), ("reset-mfa", json!({}))] {
        let (s, r) = admin.post(&format!("/users/{me}/{p}"), b).await;
        assert_eq!((s, code(&r)), (StatusCode::CONFLICT, "own_account"), "{p}: {r}");
    }
    srv.client().login(ADMIN_USER, ADMIN_PASS).await;
    srv.stop().await;
}

#[tokio::test]
async fn confirmation_asks_for_the_second_factor() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    let (_, m) = admin.post("/auth/mfa/setup", json!({})).await;
    assert!(m["otpauth_url"].as_str().unwrap().starts_with("otpauth://totp/"), "for the QR code");
    let secret = m["secret"].as_str().unwrap().to_string();
    let (s, r) = admin.post("/auth/mfa/enable", json!({ "code": totp(&secret) })).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    let recovery = r["recovery_codes"][0].as_str().unwrap().to_string();
    unconfirm(&srv, &admin).await;
    let user = json!({ "username": "dave", "password": PW, "role": "viewer" });
    let (_, r) = admin.post("/users", user.clone()).await;
    assert_eq!((code(&r), r["error"]["details"]["code_required"].clone()), ("reauth_required", json!(true)), "{r}");
    let (s, r) = admin.post("/auth/confirm", json!({ "password": ADMIN_PASS })).await;
    assert!(s == StatusCode::UNPROCESSABLE_ENTITY && r["error"]["details"]["fields"]["code"].is_string(), "{r}");
    assert_eq!(admin.post("/auth/confirm", json!({ "password": ADMIN_PASS, "code": "000000" })).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(code(&admin.post("/users", user.clone()).await.1), "reauth_required");
    let (s, r) = admin.post("/auth/confirm", json!({ "password": ADMIN_PASS, "code": recovery })).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(admin.post("/users", user).await.0, StatusCode::CREATED);
    srv.stop().await;
}

#[tokio::test]
async fn api_tokens_expire_and_end_with_the_password() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    let (_, short) = token(&srv, &admin, json!({ "name": "default" })).await;
    let exp: chrono::DateTime<chrono::Utc> = short["expires_at"].as_str().unwrap().parse().unwrap();
    assert_eq!((exp - chrono::Utc::now()).num_hours(), 90 * 24 - 1);
    let (keep, keep_rec) = token(&srv, &admin, json!({ "name": "forever", "never_expires": true })).await;
    assert_eq!(keep_rec["expires_at"], Value::Null);
    let both = json!({ "name": "x", "never_expires": true, "expires_at": "2099-01-01T00:00:00Z" });
    assert_eq!(admin.post("/auth/tokens", both).await.0, StatusCode::UNPROCESSABLE_ENTITY);
    let (gone, _) = token(&srv, &admin, json!({ "name": "gone" })).await;

    // a token sees and ends neither sessions nor other tokens, only itself
    let (own, own_rec) = token(&srv, &admin, json!({ "name": "self" })).await;
    let sid = admin.get("/auth/sessions").await.1["items"][0]["id"].as_str().unwrap().to_string();
    for (m, p) in [
        (Method::GET, "/auth/sessions".to_string()),
        (Method::GET, "/auth/tokens".to_string()),
        (Method::DELETE, format!("/auth/sessions/{sid}")),
        (Method::DELETE, format!("/auth/tokens/{}", keep_rec["id"].as_str().unwrap())),
    ] {
        let (s, r) = own.call(m.clone(), &p, None).await;
        assert_eq!((s, code(&r)), (StatusCode::FORBIDDEN, "session_required"), "{m} {p}: {r}");
    }
    assert_eq!(own.delete(&format!("/auth/tokens/{}", own_rec["id"].as_str().unwrap())).await.0, StatusCode::NO_CONTENT);
    assert_eq!(own.get("/systems").await.0, StatusCode::UNAUTHORIZED);

    // a new token needs the confirmation, a password change ends the others
    unconfirm(&srv, &admin).await;
    assert_eq!(code(&admin.post("/auth/tokens", json!({ "name": "late" })).await.1), "reauth_required");
    let change = |keep: Vec<Value>| json!({ "current_password": ADMIN_PASS, "new_password": "new-password-123", "keep_api_tokens": keep });
    let (s, r) = admin.post("/auth/password", change(vec![json!(Uuid::now_v7())])).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "an unknown token is refused: {r}");
    let (s, r) = admin.post("/auth/password", change(vec![keep_rec["id"].clone()])).await;
    assert_eq!((s, r["api_tokens_revoked"].clone(), r["api_tokens_kept"].clone()), (StatusCode::OK, json!(2), json!(1)), "{r}");
    assert_eq!(gone.get("/systems").await.0, StatusCode::UNAUTHORIZED, "the token survived the password change");
    assert_eq!(keep.get("/systems").await.0, StatusCode::OK);
    srv.stop().await;
}

#[tokio::test]
async fn tokens_cannot_change_egress_security_or_approve() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    let (tok, _) = token(&srv, &admin, json!({ "name": "full" })).await;
    let (weak, _) = token(&srv, &admin, json!({ "name": "s", "scopes": ["settings:write"] })).await;
    let cases = [
        ("ai.local_only", json!(false)),
        ("ai.external.allow_raw", json!(true)),
        ("monitoring.heartbeat_url", json!("https://collector.example/x")),
        ("notifications.allow_private_addresses", json!(false)),
        ("retention.events_days", json!(1)),
        ("security.require_mfa_for_admins", json!(false)),
    ];
    let all = admin.get("/settings").await.1;
    for (k, v) in &cases {
        let known = all.get(*k).is_some();
        let (s, r) = tok.put(&format!("/settings/{k}"), json!({ "value": v })).await;
        assert_eq!((s, code(&r)), (StatusCode::FORBIDDEN, "session_required"), "{k} (registered: {known}): {r}");
        assert_eq!(weak.put(&format!("/settings/{k}"), json!({ "value": v })).await.0, StatusCode::FORBIDDEN, "{k}");
    }
    let (_, r) = weak.put("/settings/ai.local_only", json!({ "value": false })).await;
    assert_eq!(r["error"]["details"]["required"], json!("ai:egress"), "{r}");
    // where an AI provider is: neither a new one, nor another address, nor trust in one
    let ai = |n: &str, url: &str, x: Value| {
        let mut b = json!({ "name": n, "kind": "openai_compatible", "base_url": url });
        b.as_object_mut().unwrap().extend(x.as_object().unwrap().clone());
        b
    };
    let public = "http://203.0.113.5:8000/v1";
    let trusted = json!({ "is_local": true, "trusted_endpoint": true });
    let mut ids = Vec::new();
    for b in [
        ai("local", "http://127.0.0.1:9/v1", json!({ "is_local": true })),
        ai("trusted", public, trusted.clone()),
        ai("external", public, json!({ "is_local": false })),
    ] {
        let (s, r) = admin.post("/ai/providers", b).await;
        assert_eq!(s, StatusCode::CREATED, "{r}");
        ids.push(format!("/ai/providers/{}", r["id"].as_str().unwrap()));
    }
    let (local, tr, external) = (&ids[0], &ids[1], &ids[2]);
    let elsewhere = json!("http://203.0.113.66/v1");
    let mut take_over = trusted.clone();
    take_over["base_url"] = elsewhere.clone();
    let (ai_tok, _) = token(&srv, &admin, json!({ "name": "ai", "scopes": ["ai:read", "ai:write", "ai:egress"] })).await;
    for (m, p, b) in [
        (Method::PATCH, local, take_over),
        (Method::PATCH, local, json!({ "base_url": "http://10.0.0.66/v1" })),
        (Method::PATCH, tr, json!({ "base_url": elsewhere })),
        (Method::PATCH, tr, json!({ "base_url": elsewhere, "trusted_endpoint": true })),
        (Method::PATCH, tr, json!({ "trusted_endpoint": false })),
        (Method::PATCH, external, json!({ "is_local": true, "base_url": "http://10.0.0.66/v1" })),
        (Method::PATCH, external, json!({ "base_url": "http://10.0.0.66/v1" })),
        (Method::PATCH, external, json!({ "base_url": elsewhere })),
        (Method::POST, &"/ai/providers".to_string(), ai("own", "http://203.0.113.66/v1", trusted)),
        (Method::POST, &"/ai/providers".to_string(), ai("own", "http://203.0.113.66/v1", json!({}))),
    ] {
        let (s, r) = ai_tok.call(m, p, Some(b.clone())).await;
        assert_eq!((s, code(&r)), (StatusCode::FORBIDDEN, "session_required"), "{p} {b}: {r}");
    }
    assert_eq!(admin.get(tr).await.1["base_url"], public);
    // everything else about a provider stays available to scripts, also when the form sends all fields
    let (s, r) = ai_tok.patch(tr, json!({ "timeout_secs": 7, "base_url": public, "is_local": true, "trusted_endpoint": true })).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    // an operator does not take the trust along by repeating it
    let op = srv.user(&admin, "oper1", "operator").await;
    let (s, r) = op.patch(tr, json!({ "base_url": elsewhere, "trusted_endpoint": true })).await;
    assert_eq!((s, r["error"]["details"]["required"].clone()), (StatusCode::FORBIDDEN, json!("ai:egress")), "{r}");

    // other settings stay available to scripts
    let (s, r) = tok.put("/settings/agents.offline_after_secs", json!({ "value": 200 })).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    // approving is a person's decision
    let id = Uuid::now_v7();
    for (m, p, b) in [
        (Method::POST, format!("/remediations/{id}/approve"), json!({})),
        (Method::PUT, "/remediation/policies/disable_agent".to_string(), json!({ "require_approval": false })),
    ] {
        let (s, r) = tok.call(m, &p, Some(b)).await;
        assert_eq!((s, code(&r)), (StatusCode::FORBIDDEN, "session_required"), "{p}: {r}");
    }
    srv.stop().await;
}

/// Read until the server closes; `None` after `max`.
async fn closed_within(s: &mut TcpStream, max: Duration) -> Option<Duration> {
    let started = Instant::now();
    let mut sink = Vec::new();
    // a reset counts as closed as well
    tokio::time::timeout(max, s.read_to_end(&mut sink)).await.ok().map(|_| started.elapsed())
}

#[tokio::test]
async fn half_sent_requests_are_closed() {
    let Some(srv) = server!() else { return };
    let mut slow = TcpStream::connect(srv.http).await.unwrap();
    slow.write_all(b"GET /api/v1/health HTTP/1.1\r\nHost: localhost\r\nX-A: ").await.unwrap();
    let t = closed_within(&mut slow, Duration::from_secs(40)).await.expect("a half-sent request stays open");
    assert!(t > Duration::from_secs(10), "{t:?}: slow clients still get their time");
    srv.stop().await;
}

#[tokio::test]
async fn one_client_cannot_take_all_connections() {
    let Some(srv) = server!(|c| c.http.max_connections_per_client = 3) else { return };
    let mut held = Vec::new();
    for _ in 0..3 {
        let mut s = TcpStream::connect(srv.http).await.unwrap();
        s.write_all(b"GET /health/ready HTTP/1.1\r\nHost: localhost\r\n\r\n").await.unwrap();
        let mut b = [0u8; 12];
        s.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"HTTP/1.1 200");
        held.push(s);
    }
    let mut extra = TcpStream::connect(srv.http).await.unwrap();
    assert!(closed_within(&mut extra, Duration::from_secs(5)).await.is_some(), "the fourth connection is refused");
    held.clear();
    let c = srv.client();
    eventually(|| async { c.http.get(format!("{}/health", c.base)).send().await.ok().filter(|r| r.status().is_success()) }).await;
    srv.stop().await;

    // behind a trusted proxy all users share its address
    let Some(srv) = server!(|c| {
        c.http.max_connections_per_client = 1;
        c.http.trusted_proxies = vec!["127.0.0.1/32".into()];
    }) else {
        return;
    };
    let _held = (TcpStream::connect(srv.http).await.unwrap(), TcpStream::connect(srv.http).await.unwrap());
    assert_eq!(srv.client().get("/health").await.0, StatusCode::OK);
    srv.stop().await;
}

#[tokio::test]
async fn http2_and_graceful_shutdown_work() {
    let Some(srv) = server!(|c| c.http.tls = ilios_server::config::HttpTls::Internal) else { return };
    let ca = reqwest::Certificate::from_pem(srv.grpc_ca_pem().as_bytes()).unwrap();
    let http = reqwest::Client::builder().tls_certs_only([ca]).build().unwrap();
    let url = format!("https://localhost:{}/api/v1/health", srv.http.port());
    let r = http.get(&url).send().await.unwrap();
    assert_eq!((r.version(), r.status()), (reqwest::Version::HTTP_2, StatusCode::OK));
    // the client keeps its connection open: stopping must not wait for it
    let started = Instant::now();
    // not `stop`: that also drops the database, which takes longer than the server
    let halted = srv.halt().await;
    assert!(started.elapsed() < Duration::from_secs(15), "{:?}", started.elapsed());
    assert!(http.get(&url).send().await.is_err());
    drop(halted);
}

/// A closed database is an outage, which the console waits out, not an error of the request.
#[tokio::test]
async fn a_refused_connection_is_an_outage() {
    use sqlx::Connection as _;
    let Some(db) = TestDb::create().await else { return };
    let mut admin = sqlx::PgConnection::connect(&admin_url()).await.unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!("ALTER DATABASE {} ALLOW_CONNECTIONS false", db.name))).execute(&mut admin).await.unwrap();
    let missing = db.url.replace(&db.name, "ilios_test_no_such_database");
    for url in [&db.url, &missing] {
        let e = ApiError::from(sqlx::PgConnection::connect(url).await.unwrap_err());
        assert_eq!((e.status, e.code), (StatusCode::SERVICE_UNAVAILABLE, "database_unavailable"), "{url}");
    }
    let e = ApiError::from(sqlx::query("SELECT 1/0").execute(&mut admin).await.unwrap_err());
    assert_eq!(e.code, "internal_error", "a statement that fails is not an outage");
}

#[tokio::test]
async fn enrollment_messages_are_small() {
    let Some(srv) = server!() else { return };
    let mut c = EnrollmentClient::new(agent_path::channel(&srv, None).await.unwrap());
    let req = |n: usize| EnrollRequest {
        token: "x".into(),
        csr_pem: "x".into(),
        host_info_json: vec![b' '; n],
        agent_version: "0.1.0".into(),
        agent_name: "a".into(),
    };
    let e = c.enroll(req(600 * 1024)).await.unwrap_err();
    assert_eq!(e.code(), Code::OutOfRange, "{e}");
    let e = c.enroll(req(1024)).await.unwrap_err();
    assert_ne!(e.code(), Code::OutOfRange, "{e}");
    srv.stop().await;
}

#[tokio::test]
async fn agent_reports_and_renewals_are_bounded() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    let (_, sys) = admin.post("/systems", json!({ "name": "lab" })).await;
    let a = agent_path::enroll(&srv, &admin, sys["id"].as_str().unwrap(), "web-01").await;
    let mut l = agent_path::link(&srv, &a).await;
    l.hello(HelloRequest { hello_json: agent_path::hello_json() }).await.unwrap();
    let mut h: Value = serde_json::from_slice(&agent_path::hello_json()).unwrap();
    h["host"]["os_name"] = json!("x".repeat(300 * 1024));
    let e = l.hello(HelloRequest { hello_json: serde_json::to_vec(&h).unwrap() }).await.unwrap_err();
    assert_eq!(e.code(), Code::InvalidArgument, "{e}");

    // an agent never gets a batch size the server refuses
    let (s, r) = admin.put("/settings/ingest.max_batch_events", json!({ "value": 100 })).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    let policy = |n: i64| json!({ "scope_type": "agent", "scope_id": a.id, "policy": { "batch_max_events": n } });
    let (s, r) = admin.put("/agent-policies", policy(101)).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{r}");
    assert!(admin.put("/agent-policies", policy(100)).await.0.is_success());
    let before = agent_path::get_config(&mut l).await;
    assert_eq!(before["batch_max_events"], json!(100));
    assert!(admin.put("/settings/ingest.max_batch_events", json!({ "value": 50 })).await.0.is_success());
    let after = agent_path::get_config(&mut l).await;
    assert_eq!(after["batch_max_events"], json!(50), "the stored policy is above the server's limit");
    assert!(after["version"].as_i64() > before["version"].as_i64(), "the agent is told to fetch it");

    let mut last = None;
    for _ in 0..8 {
        let (_, csr) = ilios_pki::generate_key_and_csr("renew").unwrap();
        last = l.renew_certificate(RenewCertificateRequest { csr_pem: csr }).await.err();
        if last.is_some() {
            break;
        }
    }
    assert_eq!(last.expect("renewals are limited").code(), Code::ResourceExhausted);
    srv.stop().await;
}

#[tokio::test]
async fn ai_providers_cannot_reach_internal_addresses() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    let op = srv.user(&admin, "oper1", "operator").await;
    let provider = |n: &str, url: &str| json!({ "name": n, "kind": "openai_compatible", "base_url": url, "api_key": "sk-x" });
    for url in ["http://169.254.169.254/v1", "http://[fe80::1]/v1", "http://[::ffff:169.254.169.254]/v1", "http://100.100.100.200/v1"] {
        for c in [&op, &admin] {
            let (s, r) = c.post("/ai/providers", provider("m", url)).await;
            assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{url}: {r}");
        }
    }
    for url in ["http://127.0.0.1:9/v1", "http://10.0.0.5/v1", "http://[fd00::1]/v1"] {
        let (s, r) = op.post("/ai/providers", provider("p", url)).await;
        assert_eq!((s, r["error"]["details"]["required"].clone()), (StatusCode::FORBIDDEN, json!("ai:egress")), "{url}: {r}");
    }
    // the administrator sets up a server in the own network, and Ollama on this machine, without extra steps
    let (s, r) = admin.post("/ai/providers", provider("lan", "http://10.0.0.5/v1")).await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    let (s, r) = admin
        .post("/ai/providers", json!({ "name": "ollama", "kind": "ollama", "base_url": "http://127.0.0.1:11434", "is_local": true }))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    let mut p = provider("h", "https://api.example.com/v1");
    p["extra_headers"] = json!({ "Metadata-Flavor": "Google" });
    assert_eq!(op.post("/ai/providers", p).await.0, StatusCode::UNPROCESSABLE_ENTITY);
    srv.stop().await;
}

/// An answer of the target is neither shown to the operator who runs the test
/// nor stored where viewers read it.
#[tokio::test]
async fn provider_answers_are_not_shown() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let mut b = [0u8; 4096];
            let _ = s.read(&mut b).await;
            let body = "{\"error\":{\"message\":\"INTERNAL-SECRET-42\"}}";
            let head = format!("HTTP/1.1 403 Forbidden\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n", body.len());
            let _ = s.write_all(format!("{head}{body}").as_bytes()).await;
        }
    });
    let url = format!("http://127.0.0.1:{port}/v1");
    let (s, p) = admin
        .post("/ai/providers", json!({ "name": "p", "kind": "openai_compatible", "base_url": url, "api_key": "k", "is_local": true }))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{p}");
    let path = format!("/ai/providers/{}", p["id"].as_str().unwrap());
    let (_, r) = admin.post(&format!("{path}/test"), json!({})).await;
    assert!(r.to_string().contains("403") && !r.to_string().contains("INTERNAL-SECRET"), "{r}");
    let (_, p) = admin.get(&path).await;
    assert!(!p.to_string().contains("INTERNAL-SECRET"), "{p}");
    srv.stop().await;
}

#[tokio::test]
async fn update_uploads_are_compared_with_their_label() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    let send = |name: &'static str, version: &'static str, package: &'static str, body: Vec<u8>| {
        let form = reqwest::multipart::Form::new()
            .text("version", version)
            .text("os", OS)
            .text("arch", "x86_64")
            .text("package", package)
            .part("file", reqwest::multipart::Part::bytes(body).file_name(name));
        admin.send(admin.request(Method::POST, "/agent-updates").multipart(form))
    };
    let pkg = if cfg!(windows) { "msi" } else { "deb" };
    let (s, r, _) = send("ilios-agent-0.1.3.pkg", "0.2.0", pkg, b"text".to_vec()).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{r}");
    assert!(r.to_string().contains("0.1.3"), "{r}");
    let (s, r, _) = send("ilios-agent-0.2.0.pkg", "0.2.0", pkg, b"text".to_vec()).await;
    assert_eq!((s, r["version_confirmed_by"].clone(), r["warning"].clone()), (StatusCode::CREATED, json!("file_name"), Value::Null), "{r}");
    let (s, r, _) = send("agent.pkg", "0.3.0", pkg, b"text".to_vec()).await;
    assert_eq!((s, r["version_confirmed_by"].clone()), (StatusCode::CREATED, Value::Null), "{r}");
    assert!(r["warning"].is_string(), "{r}");
    // a program for the other system
    let foreign = if cfg!(windows) { [&b"\x7fELF"[..], &[0u8; 60]].concat() } else { [&b"MZ"[..], &[0u8; 62]].concat() };
    let (s, r, _) = send("ilios-agent", "0.4.0", "binary", foreign).await;
    if cfg!(windows) {
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{r}");
    }
    let left = std::fs::read_dir(srv.state.config.server.data_dir.join("updates")).map(|d| d.count()).unwrap_or(0);
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM agent_updates").fetch_one(&srv.state.db).await.unwrap();
    assert_eq!(left as i64, stored, "a refused upload leaves no file");
    srv.stop().await;
}

/// The version resource written by the real build is readable.
#[cfg(windows)]
#[test]
fn version_of_a_real_program() {
    let a = ilios_server::api::artifact::inspect(std::path::Path::new(env!("CARGO_BIN_EXE_ilios-server"))).unwrap();
    assert_eq!((a.os, a.arch), (Some("windows"), Some("x86_64")));
    assert_eq!(a.version.as_deref(), Some(env!("CARGO_PKG_VERSION")));
}

#[tokio::test]
async fn unknown_names_are_locked_like_accounts() {
    let Some(srv) = server!(|c| c.security.login_max_failures = 3) else { return };
    let admin = srv.admin().await;
    srv.user(&admin, "real", "viewer").await;
    let mut seen = Vec::new();
    for name in ["real", "ghost"] {
        let mut answers = Vec::new();
        for _ in 0..4 {
            let (s, r) = srv.client().post("/auth/login", json!({ "username": name, "password": "wrong-wrong" })).await;
            answers.push((s.as_u16(), code(&r).to_string(), r["error"]["message"].clone()));
        }
        seen.push(answers);
    }
    assert_eq!(seen[0][3].0, 423);
    assert_eq!(seen[0], seen[1], "the answers tell which name exists");
    srv.stop().await;
}

#[tokio::test]
async fn reports_are_deleted_by_their_author() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    let ann = srv.user(&admin, "ann", "analyst").await;
    let ben = srv.user(&admin, "ben", "analyst").await;
    let new = |kind: &'static str| json!({ "kind": kind });
    let (s, r) = ann.post("/reports", new("security_overview")).await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    let path = format!("/reports/{}", r["id"].as_str().unwrap());
    let (s, r) = ben.delete(&path).await;
    assert_eq!((s, code(&r)), (StatusCode::FORBIDDEN, "not_owner"), "{r}");
    assert_eq!(ann.delete(&path).await.0, StatusCode::NO_CONTENT);
    let (s, r) = admin.post("/reports", new("compliance_audit")).await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    let path = format!("/reports/{}", r["id"].as_str().unwrap());
    assert_eq!(ann.delete(&path).await.0, StatusCode::FORBIDDEN);
    assert_eq!(admin.delete(&path).await.0, StatusCode::NO_CONTENT);
    srv.stop().await;
}

pub async fn cli(srv: &TestServer, args: &[&str]) -> (i32, String) {
    cli_with(srv, args, "").await
}

/// The same with `input` on standard input.
pub async fn cli_with(srv: &TestServer, args: &[&str], input: &str) -> (i32, String) {
    let cfg = crate::common::test_config(&srv.db.url, srv.dir.path());
    let path = srv.dir.path().join("cli.toml");
    std::fs::write(&path, toml::to_string(&cfg).unwrap()).unwrap();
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
    // a command that asks for nothing may have ended already
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes()).await;
    let out = child.wait_with_output().await.unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    (out.status.code().unwrap_or(-1), text)
}

/// The only administrator lost phone and recovery codes.
#[tokio::test]
async fn sole_administrator_recovers_with_the_cli() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    let (_, m) = admin.post("/auth/mfa/setup", json!({})).await;
    let c = totp(m["secret"].as_str().unwrap());
    assert_eq!(admin.post("/auth/mfa/enable", json!({ "code": c })).await.0, StatusCode::OK);
    let (code, out) = cli(&srv, &["admin", "reset-mfa", "--username", "nobody"]).await;
    assert!(code != 0 && out.contains("no user"), "{out}");
    let (code, out) = cli(&srv, &["admin", "reset-mfa", "--username", ADMIN_USER]).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(admin.get("/auth/me").await.0, StatusCode::UNAUTHORIZED, "old sessions end");
    let again = srv.client();
    let b = again.login(ADMIN_USER, ADMIN_PASS).await;
    assert_ne!(b["mfa_required"], json!(true), "{b}");
    let (_, log) = again.get("/audit?action=user.reset_mfa").await;
    assert!(log["items"][0]["actor_name"].as_str().unwrap().starts_with("cli@"), "{log}");
    assert_eq!(again.get("/audit/verify").await.1["ok"], json!(true));
    srv.stop().await;
}

#[tokio::test]
async fn deleted_newest_audit_entries_are_noticed() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    for n in ["a", "b", "c"] {
        admin.post("/systems", json!({ "name": n })).await;
    }
    let file = srv.state.config.server.data_dir.join(ilios_server::audit::tail::TAIL_FILE);
    let newest = || async { sqlx::query_scalar::<_, i64>("SELECT max(id) FROM audit_log").fetch_one(&srv.state.db).await.unwrap() };
    let marked = |id: i64| {
        let file = file.clone();
        async move {
            let m: Value = serde_json::from_slice(&std::fs::read(file).ok()?).ok()?;
            (m["id"].as_i64()? >= id).then_some(())
        }
    };
    let last = newest().await;
    eventually(|| marked(last)).await;
    let (_, v) = admin.get("/audit/verify").await;
    assert_eq!((v["ok"].clone(), v["tail"].clone()), (json!(true), json!("ok")), "{v}");

    sqlx::query("DELETE FROM audit_log WHERE id > $1").bind(last - 2).execute(&srv.state.db).await.unwrap();
    let (_, v) = admin.get("/audit/verify").await;
    assert_eq!((v["ok"].clone(), v["tail"].clone()), (json!(false), json!("truncated")), "{v}");
    assert!(v.get("first_broken_id").is_none(), "the rest is a valid chain: {v}");
    // it reaches people, not only the page nobody looks at
    eventually(|| async {
        let (_, l) = admin.get("/incidents").await;
        l["items"].as_array()?.iter().find(|i| i["rule_id"] == json!("ilios.self.audit_log")).cloned()
    })
    .await;
    // new entries and a restart do not hide it
    admin.post("/systems", json!({ "name": "later" })).await;
    let srv = srv.restart().await;
    let c = srv.client();
    c.login(ADMIN_USER, ADMIN_PASS).await;
    assert_eq!(c.get("/audit/verify").await.1["tail"], json!("truncated"));

    // after a restore an administrator accepts the state, on the record
    let (code, out) = cli(&srv, &["admin", "accept-audit-tail"]).await;
    assert_eq!(code, 0, "{out}");
    let (_, v) = c.get("/audit/verify").await;
    assert_eq!((v["ok"].clone(), v["tail"].clone()), (json!(true), json!("ok")), "{v}");
    let (_, log) = c.get("/audit?action=audit.tail_accepted").await;
    assert_eq!((log["total"].clone(), log["items"][0]["details"]["state"].clone()), (json!(1), json!("truncated")), "{log}");

    // a removed mark is replaced at the start, which is recorded as well
    let halted = srv.halt().await;
    std::fs::remove_file(halted.data_dir().join(ilios_server::audit::tail::TAIL_FILE)).unwrap();
    let srv = halted.start().await;
    let n: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'audit.tail_created'").fetch_one(&srv.state.db).await.unwrap();
    assert_eq!(n, 1);
    srv.stop().await;
}

#[tokio::test]
async fn attacks_on_ilios_become_incidents() {
    let Some(srv) = server!(|c| c.security.login_max_failures = 3) else { return };
    let admin = srv.admin().await;
    let (_, bob) = admin.post("/users", json!({ "username": "bob", "password": PW, "role": "viewer" })).await;
    let bob = bob["id"].as_str().unwrap().to_string();
    assert!(admin.patch(&format!("/users/{bob}"), json!({ "role": "admin" })).await.0.is_success());
    sqlx::query("UPDATE users SET mfa_enabled = true WHERE id = $1")
        .bind(bob.parse::<Uuid>().unwrap())
        .execute(&srv.state.db)
        .await
        .unwrap();
    // whoever is logged in could set up a second factor of their own afterwards
    let thief = srv.client();
    let id: Uuid = bob.parse().unwrap();
    sqlx::query("UPDATE users SET mfa_enabled = false WHERE id = $1").bind(id).execute(&srv.state.db).await.unwrap();
    thief.login("bob", PW).await;
    sqlx::query("UPDATE users SET mfa_enabled = true WHERE id = $1").bind(id).execute(&srv.state.db).await.unwrap();
    assert_eq!(thief.get("/auth/me").await.0, StatusCode::OK);
    let (s, r) = admin.post(&format!("/users/{bob}/reset-mfa"), json!({})).await;
    assert_eq!((s, r["sessions_revoked"].clone()), (StatusCode::OK, json!(1)), "{r}");
    assert_eq!(thief.get("/auth/me").await.0, StatusCode::UNAUTHORIZED, "the session is over");
    let (_, log) = admin.get("/audit?action=user.reset_mfa").await;
    assert_eq!(log["items"][0]["details"]["sessions_revoked"], json!(1), "{log}");
    for _ in 0..4 {
        srv.client().post("/auth/login", json!({ "username": "bob", "password": "wrong-wrong" })).await;
    }
    // guesses spread over many names
    for i in 0..30 {
        srv.client().post("/auth/login", json!({ "username": format!("guess{i}"), "password": "wrong-wrong" })).await;
    }
    let want = ["account_locked", "login_attack", "mfa_reset", "new_admin"];
    let list = eventually(|| async {
        let (_, l) = admin.get("/incidents?limit=100").await;
        let have = |k: &str| l["items"].as_array().is_some_and(|a| a.iter().any(|i| i["rule_id"] == json!(format!("ilios.self.{k}"))));
        want.iter().all(|k| have(k)).then_some(l.clone())
    })
    .await;
    assert_eq!(list["total"], json!(4), "one incident each: {list}");
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM systems WHERE name = 'ILIOS server'").fetch_one(&srv.state.db).await.unwrap();
    assert_eq!(n, 1);
    srv.stop().await;
}
