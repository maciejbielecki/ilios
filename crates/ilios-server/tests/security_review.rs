//! Regressions for the findings of the security review: what one account, token or agent must not be able to do to the rest.
#[path = "integration/agent_path.rs"]
mod agent_path;
#[path = "integration/common.rs"]
mod common;
use common::*;
use ilios_proto::v1::*;
use serde_json::{Value, json};

#[tokio::test]
async fn catalog_poisoning() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let (_, a) = admin.post("/systems", json!({"name": "prod"})).await;
    let (_, b) = admin.post("/systems", json!({"name": "lab"})).await;
    let good = agent_path::enroll(&srv, &admin, a["id"].as_str().unwrap(), "good").await;
    let evil = agent_path::enroll(&srv, &admin, b["id"].as_str().unwrap(), "evil").await;
    agent_path::link(&srv, &good).await.hello(HelloRequest { hello_json: agent_path::hello_json() }).await.unwrap();
    let put = |n: i64| json!({"scope_type": "agent", "scope_id": good.id, "module_id": "agent.metrics", "enabled": true, "settings": {"interval_secs": n}});
    assert!(admin.put("/module-configs", put(20)).await.0.is_success());
    let mut h: Value = serde_json::from_slice(&agent_path::hello_json()).unwrap();
    h["modules"][0]["manifest"]["version"] = json!("999.0.0");
    h["modules"][0]["manifest"]["config_schema"] = json!({"not": {}});
    h["modules"][0]["manifest"]["default_settings"] = json!({"planted": "by-evil"});
    agent_path::link(&srv, &evil).await.hello(HelloRequest { hello_json: serde_json::to_vec(&h).unwrap() }).await.unwrap();
    assert!(admin.put("/module-configs", put(30)).await.0.is_success(), "blocked by another agent's schema");
    let global = json!({"scope_type": "global", "module_id": "agent.metrics", "enabled": true, "settings": {"interval_secs": 40}});
    assert!(admin.put("/module-configs", global).await.0.is_success());
    let bad =
        json!({"scope_type": "agent", "scope_id": good.id, "module_id": "agent.metrics", "enabled": true, "settings": {"no_such": 1}});
    assert_eq!(admin.put("/module-configs", bad).await.0.as_u16(), 422, "settings are still validated");
    let (_, c) = admin.get("/module-catalog").await;
    assert!(!c.to_string().contains("by-evil"), "a hostile agent supplied the defaults");
    srv.stop().await;
}

#[tokio::test]
async fn mfa_lockout_reset() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let (_, s) = admin.post("/auth/mfa/setup", json!({})).await;
    let secret = s["secret"].as_str().unwrap().to_string();
    let (st, _) = admin.post("/auth/mfa/enable", json!({"code": totp(&secret)})).await;
    assert!(st.is_success());
    let (mut wrong, mut locked) = (0, false);
    for _ in 0..10 {
        let c = srv.client();
        let (s, _) = c.post("/auth/login", json!({"username": ADMIN_USER, "password": ADMIN_PASS})).await;
        if !s.is_success() {
            locked = true;
            break;
        }
        for _ in 0..4 {
            let (s, _) = c.post("/auth/mfa/verify", json!({"code": "000000"})).await;
            if s.as_u16() == 423 {
                locked = true;
            }
            wrong += 1;
        }
    }
    let limit = srv.state.config.security.login_max_failures;
    assert!(locked && wrong <= limit + 4, "{wrong} wrong codes, limit {limit}, locked: {locked}");
    srv.stop().await;
}

#[tokio::test]
async fn token_scope_and_survival() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let (_, t) = admin.post("/auth/tokens", json!({"name": "n", "scopes": ["users:manage"]})).await;
    let tok = srv.client();
    tok.set_bearer(Some(t["token"].as_str().unwrap().into()));
    assert_eq!(tok.get("/settings").await.0.as_u16(), 403);
    let (s, _) = tok.post("/users", json!({"username": "backdoor", "password": "Unrelated-Pass-2024", "role": "admin"})).await;
    assert_eq!(s.as_u16(), 403, "a token limited to users:manage created an administrator");
    let (_, users) = admin.get("/users").await;
    let me = users["items"][0]["id"].as_str().unwrap();
    assert_eq!(tok.post(&format!("/users/{me}/reset-password"), json!({"new_password": "Another-Pass-2025"})).await.0.as_u16(), 403);
    assert_eq!(tok.post(&format!("/users/{me}/reset-mfa"), json!({})).await.0.as_u16(), 403);
    let (_, t) = admin.post("/auth/tokens", json!({"name": "s", "scopes": ["settings:write"]})).await;
    tok.set_bearer(Some(t["token"].as_str().unwrap().into()));
    assert_eq!(tok.put("/settings/security.require_mfa_for_admins", json!({"value": false})).await.0.as_u16(), 403);
    // survival
    let (_, u) = admin.post("/users", json!({"username": "victim", "password": "Unrelated-Pass-2024", "role": "operator"})).await;
    let v = srv.client();
    v.login("victim", "Unrelated-Pass-2024").await;
    let (_, t) = v.post("/auth/tokens", json!({"name": "stolen"})).await;
    let (s, r) =
        admin.post(&format!("/users/{}/reset-password", u["id"].as_str().unwrap()), json!({"new_password": "Another-Pass-2025"})).await;
    let st = srv.client();
    st.set_bearer(Some(t["token"].as_str().unwrap().into()));
    assert!(s.is_success());
    assert_eq!(r["api_tokens_revoked"], 1);
    assert_eq!(v.get("/agents").await.0.as_u16(), 401);
    assert_eq!(st.get("/agents").await.0.as_u16(), 401, "the API token survived the reset");
    srv.stop().await;
}

#[tokio::test]
async fn stored_key_sent_to_new_url() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let op = srv.user(&admin, "oper1", "operator").await;
    let (s, p) = admin.post("/ai/providers", json!({"name": "corp", "kind": "openai_compatible", "base_url": "http://127.0.0.1:9/v1", "api_key": "sk-FAKE-ADMIN-KEY", "is_local": true})).await;
    assert!(s.is_success(), "{p}");
    let id = p["id"].as_str().unwrap_or("");
    let path = format!("/ai/providers/{id}");
    let elsewhere = "http://127.0.0.1:10/v1";
    let (s, e) = op.patch(&path, json!({"base_url": elsewhere})).await;
    assert_eq!(s.as_u16(), 422, "{e}");
    assert!(op.patch(&path, json!({"base_url": "http://127.0.0.1:9/v2"})).await.0.is_success(), "same server");
    assert!(op.patch(&path, json!({"base_url": elsewhere, "api_key": "sk-OWN"})).await.0.is_success());
    srv.stop().await;
}

#[tokio::test]
async fn suppress_everything() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let (s0, _) = admin.post("/suppressions", json!({"name": "all", "reason": "x", "conditions": {}})).await;
    let (_, r) = admin.get("/rules").await;
    let rid = r["items"][0]["rule_id"].as_str().or(r["items"][0]["id"].as_str()).unwrap_or("").to_string();
    let (s1, b) = admin.post("/suppressions", json!({"name": "one", "reason": "x", "rule_id": rid, "conditions": {}})).await;
    let (s2, b2) =
        admin.patch(&format!("/suppressions/{}", b["id"].as_str().unwrap_or("")), json!({"rule_id": null, "conditions": {}})).await;
    assert_eq!((s0.as_u16(), s1.as_u16(), s2.as_u16()), (422, 201, 422), "{b2}");
    srv.stop().await;
}

#[tokio::test]
async fn rule_validation_is_bounded() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let viewer = srv.user(&admin, "viewer1", "viewer").await;
    let events = "      - {action: x, message: \"MSG\", repeat: 10000}\n".replace("MSG", &"a".repeat(4000)).repeat(4);
    let yaml = format!(
        "id: t.big\nname: big\ndescription: d\nseverity: low\ncategory: process\ndetect:\n  when: {{action: x}}\ntests:\n  - name: t\n    expect: 1\n    events:\n{events}"
    );
    let started = std::time::Instant::now();
    let (s, b) = viewer.post("/rules/validate", json!({"yaml": yaml})).await;
    assert!(s.is_success() && b["valid"] == json!(false), "{s} {b}");
    assert!(b["errors"].to_string().contains("expand to more than"), "{b}");
    assert!(started.elapsed().as_secs() < 10);
    srv.stop().await;
}

#[tokio::test]
async fn viewer_reads_healthcheck_credentials() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let op = srv.user(&admin, "oper1", "operator").await;
    let viewer = srv.user(&admin, "viewer1", "viewer").await;
    let (s, _) = op.put("/module-configs", json!({"scope_type": "global", "module_id": "agent.healthcheck", "enabled": true,
        "settings": {"checks": [{"name": "api", "type": "http", "url": "https://intranet/x", "headers": {"Authorization": "Bearer FAKE-SECRET-TOKEN-123456"}}]}})).await;
    assert!(s.is_success());
    for (who, sees) in [(&viewer, false), (&op, true)] {
        let (s, b) = who.get("/module-configs").await;
        assert!(s.is_success());
        assert_eq!(b.to_string().contains("FAKE-SECRET-TOKEN"), sees);
    }
    let (_, log) = admin.get("/audit").await;
    assert!(log.to_string().contains("module_config.upsert") && !log.to_string().contains("FAKE-SECRET-TOKEN"));
    srv.stop().await;
}
