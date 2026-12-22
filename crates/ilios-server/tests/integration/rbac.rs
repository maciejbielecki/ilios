//! Role/permission matrix and users/systems CRUD rules.

use reqwest::{Method, StatusCode};
use serde_json::json;

use crate::common::{ADMIN_USER, Client};
use crate::server;

/// (method, path, body, permission needed) — `None` = any authenticated user.
fn cases(system_id: &str) -> Vec<(Method, String, Option<serde_json::Value>, Option<&'static str>)> {
    vec![
        (Method::GET, "/dashboard/overview".into(), None, Some("dashboard:read")),
        (Method::GET, "/dashboard/timeseries?metric=events&group_by=category".into(), None, Some("dashboard:read")),
        (Method::GET, "/systems".into(), None, Some("systems:read")),
        (Method::PATCH, format!("/systems/{system_id}"), Some(json!({ "owner": "ops" })), Some("systems:write")),
        (Method::GET, "/agents".into(), None, Some("agents:read")),
        (Method::GET, "/agent-updates".into(), None, Some("agents:read")),
        (Method::GET, "/enrollment-tokens".into(), None, Some("agents:enroll")),
        (Method::GET, "/events".into(), None, Some("events:read")),
        (Method::GET, "/events/top?field=host".into(), None, Some("events:read")),
        (Method::GET, "/events/histogram".into(), None, Some("events:read")),
        (Method::GET, "/module-catalog".into(), None, Some("modules:read")),
        (Method::GET, "/module-configs".into(), None, Some("modules:read")),
        (
            Method::PUT,
            "/agent-policies".into(),
            Some(json!({ "scope_type": "global", "policy": { "heartbeat_interval_secs": 30 } })),
            Some("modules:write"),
        ),
        (Method::GET, "/collection-profiles".into(), None, Some("modules:read")),
        (Method::GET, "/collection-profiles/assignments".into(), None, Some("modules:read")),
        (
            Method::PUT,
            "/collection-profiles/assignments".into(),
            Some(json!({ "scope_type": "system", "scope_id": system_id, "profile": "minimal" })),
            Some("modules:write"),
        ),
        (Method::GET, "/maintenance-windows".into(), None, Some("rules:read")),
        (
            Method::POST,
            "/maintenance-windows".into(),
            Some(json!({ "name": "w", "scope_type": "system", "scope_id": system_id, "schedule": {
                "type": "weekly", "weekdays": ["sun"], "start_time": "02:00", "end_time": "03:00", "time_zone": "UTC" } })),
            Some("rules:write"),
        ),
        (Method::GET, "/summary".into(), None, Some("integrations:read")),
        (
            Method::PUT,
            "/summary".into(),
            Some(json!({ "enabled": false, "frequency": "daily", "hour": 8, "time_zone": "UTC", "channel_ids": [] })),
            Some("integrations:write"),
        ),
        (Method::GET, "/audit".into(), None, Some("audit:read")),
        (Method::GET, "/audit/verify".into(), None, Some("audit:read")),
        (Method::GET, "/settings".into(), None, Some("settings:read")),
        (Method::PUT, "/settings/ui.instance_name".into(), Some(json!({ "value": "ILIOS test" })), Some("settings:write")),
        (Method::GET, "/users".into(), None, Some("users:manage")),
        (Method::GET, "/auth/me".into(), None, None),
        (Method::GET, "/auth/sessions".into(), None, None),
    ]
}

#[tokio::test]
async fn permission_matrix_per_role() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    let (_, sys) = admin.post("/systems", json!({ "name": "prod" })).await;
    let sid = sys["id"].as_str().unwrap().to_string();
    let mut clients: Vec<(&str, Option<Client>)> = vec![("admin", None)];
    for role in ["operator", "analyst", "viewer"] {
        clients.push((role, Some(srv.user(&admin, &format!("u_{role}"), role).await)));
    }
    for (role, client) in &clients {
        let c = client.as_ref().unwrap_or(&admin);
        let r: ilios_core::Role = role.parse().unwrap();
        for (m, path, body, perm) in cases(&sid) {
            let (s, b) = c.call(m.clone(), &path, body.clone()).await;
            let allowed = match perm {
                None => true,
                Some(p) => r.has(p.parse().unwrap()),
            };
            if allowed {
                assert!(s.is_success(), "{role} {m} {path}: expected success, got {s} {b}");
            } else {
                assert_eq!(s, StatusCode::FORBIDDEN, "{role} {m} {path}: {b}");
                assert_eq!(b["error"]["code"], "forbidden");
                assert_eq!(b["error"]["details"]["required"], json!(perm.unwrap()));
            }
        }
    }
    // denials are audited
    let denied: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE outcome = 'denied'").fetch_one(&srv.state.db).await.unwrap();
    assert!(denied > 0);
    srv.stop().await;
}

/// Publishing or deleting agent builds (what agents download and install)
/// needs the admin-only `updates:manage`; `agents:write` is not enough and a
/// scoped token cannot gain it. Listing stays on `agents:read`.
#[tokio::test]
async fn agent_updates_need_admin_only_permission() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    let op = srv.user(&admin, "olaf", "operator").await;
    assert!(ilios_core::Role::Operator.has(ilios_core::Permission::AgentsWrite), "precondition: operator holds agents:write");
    let form = || {
        reqwest::multipart::Form::new()
            .text("version", "9.9.9")
            .text("os", "linux")
            .text("arch", "x86_64")
            .text("package", "binary")
            .part("file", reqwest::multipart::Part::bytes(b"#!/bin/sh\nexit 0\n".to_vec()).file_name("ilios-agent"))
    };
    let (s, b, _) = op.send(op.request(Method::POST, "/agent-updates").multipart(form())).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{b}");
    assert_eq!(b["error"]["details"]["required"], "updates:manage");
    let (s, up, _) = admin.send(admin.request(Method::POST, "/agent-updates").multipart(form())).await;
    assert_eq!(s, StatusCode::CREATED, "{up}");
    let id = up["id"].as_str().unwrap().to_string();
    let (s, l) = op.get("/agent-updates").await;
    assert_eq!((s, l["total"].clone()), (StatusCode::OK, json!(1)), "listing stays on agents:read");
    let (s, b) = op.delete(&format!("/agent-updates/{id}")).await;
    assert_eq!((s, b["error"]["details"]["required"].clone()), (StatusCode::FORBIDDEN, json!("updates:manage")), "{b}");
    assert_eq!(admin.get("/agent-updates").await.1["total"], json!(1), "operator delete changed nothing");
    // an operator cannot mint a token carrying the permission
    let (s, b) = op.post("/auth/tokens", json!({ "name": "t", "scopes": ["updates:manage"] })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
    // an operator token scoped to everything still cannot publish
    let (s, t) = op.post("/auth/tokens", json!({ "name": "t2" })).await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    let tc = srv.client();
    tc.set_bearer(Some(t["token"].as_str().unwrap().to_string()));
    let (s, _, _) = tc.send(tc.request(Method::POST, "/agent-updates").multipart(form())).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(admin.delete(&format!("/agent-updates/{id}")).await.0, StatusCode::NO_CONTENT);
    let me: serde_json::Value = admin.get("/auth/me").await.1;
    assert!(me.to_string().contains("updates:manage"), "admin's permission list carries updates:manage: {me}");
    let me: serde_json::Value = op.get("/auth/me").await.1;
    assert!(!me.to_string().contains("updates:manage") && !me.to_string().contains("ai:egress"), "{me}");
    srv.stop().await;
}

#[tokio::test]
async fn unknown_routes_and_missing_resources() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    // unknown route: bare 404, no envelope
    let (s, b, _) = admin.send(admin.request(Method::GET, "/no-such-endpoint")).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert!(b.is_null(), "{b}");
    // an unknown path below a real section is a bare 404 as well
    assert_eq!(admin.get("/incidents/stats/no-such-thing").await, (StatusCode::NOT_FOUND, serde_json::Value::Null));
    assert_eq!(admin.get("/incidents").await.0, StatusCode::OK);
    // missing resource on a known route: 404 with envelope
    let (s, b) = admin.get(&format!("/systems/{}", uuid::Uuid::now_v7())).await;
    assert_eq!((s, b["error"]["code"].clone()), (StatusCode::NOT_FOUND, json!("not_found")));
    // malformed path parameter / query → validation error with fields
    let (s, b) = admin.get("/systems/not-a-uuid").await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
    assert_eq!(b["error"]["code"], "validation_failed");
    let (s, b) = admin.post("/systems", json!({ "name": "a", "criticality": "high" })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
    assert!(b["error"]["details"]["fields"].is_object(), "{b}");
    let (s, b) = admin.post("/systems", json!({ "name": "a", "bogus": 1 })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
    srv.stop().await;
}

#[tokio::test]
async fn users_crud_and_last_admin_protection() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    let me_id = admin.get("/auth/me").await.1["user"]["id"].as_str().unwrap().to_string();

    // the only admin cannot be demoted, disabled or deleted
    let (s, b) = admin.patch(&format!("/users/{me_id}"), json!({ "role": "viewer" })).await;
    assert_eq!((s, b["error"]["code"].clone()), (StatusCode::CONFLICT, json!("last_admin")), "{b}");
    assert_eq!(admin.patch(&format!("/users/{me_id}"), json!({ "disabled": true })).await.0, StatusCode::CONFLICT);
    assert_eq!(admin.delete(&format!("/users/{me_id}")).await.0, StatusCode::CONFLICT);

    // create / duplicate / list / update
    let (s, u) = admin
        .post("/users", json!({ "username": "bob", "password": "Unrelated-Pass-2024", "role": "analyst", "email": "bob@example.com" }))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{u}");
    assert!(u.get("password_hash").is_none());
    let bob = u["id"].as_str().unwrap().to_string();
    let (s, b) = admin.post("/users", json!({ "username": "BOB", "password": "Unrelated-Pass-2024", "role": "analyst" })).await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");
    let (s, b) = admin.post("/users", json!({ "username": "eve", "password": "Unrelated-Pass-2024", "role": "root" })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
    let (s, list) = admin.get("/users?role=analyst").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(list["total"], json!(1));
    for k in ["items", "total", "limit", "offset"] {
        assert!(list.get(k).is_some(), "paginated envelope lacks {k}");
    }
    let bob_c = srv.client();
    bob_c.login("bob", "Unrelated-Pass-2024").await;

    // second admin → first can now be demoted
    let (s, _) = admin.patch(&format!("/users/{bob}"), json!({ "role": "admin" })).await;
    assert_eq!(s, StatusCode::OK);
    // disabling a user ends their sessions
    let (s, _) = admin.patch(&format!("/users/{bob}"), json!({ "disabled": true })).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(bob_c.get("/auth/me").await.0, StatusCode::UNAUTHORIZED);
    let (s, b) = srv.client().post("/auth/login", json!({ "username": "bob", "password": "Unrelated-Pass-2024" })).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{b}");
    admin.patch(&format!("/users/{bob}"), json!({ "disabled": false })).await;

    // reset password → must change it at next login
    let (s, _) = admin.post(&format!("/users/{bob}/reset-password"), json!({ "new_password": "Second-Pass-2024" })).await;
    assert_eq!(s, StatusCode::OK);
    let b2 = srv.client();
    b2.login("bob", "Second-Pass-2024").await;
    let (s, b) = b2.get("/systems").await;
    assert_eq!((s, b["error"]["code"].clone()), (StatusCode::FORBIDDEN, json!("password_change_required")));
    assert_eq!(
        b2.post("/auth/password", json!({ "current_password": "Second-Pass-2024", "new_password": "Third-Pass-2024" })).await.0,
        StatusCode::OK
    );
    assert_eq!(b2.get("/systems").await.0, StatusCode::OK);

    assert_eq!(admin.patch(&format!("/users/{me_id}"), json!({ "role": "operator" })).await.0, StatusCode::OK);
    assert_eq!(admin.get("/users").await.0, StatusCode::FORBIDDEN, "demoted user lost users:manage");
    let _ = ADMIN_USER;
    srv.stop().await;
}

#[tokio::test]
async fn systems_crud() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    let (s, a) = admin.post("/systems", json!({ "name": "erp", "environment": "staging", "criticality": 3, "tags": ["sap"] })).await;
    assert_eq!(s, StatusCode::CREATED, "{a}");
    assert_eq!((a["agent_count"].clone(), a["open_incidents"].clone()), (json!(0), json!(0)));
    let id = a["id"].as_str().unwrap().to_string();
    assert_eq!(admin.post("/systems", json!({ "name": "erp" })).await.0, StatusCode::CONFLICT);
    assert_eq!(admin.post("/systems", json!({ "name": "x", "criticality": 9 })).await.0, StatusCode::UNPROCESSABLE_ENTITY);
    let (s, u) = admin.patch(&format!("/systems/{id}"), json!({ "description": "core" })).await;
    assert_eq!((s, u["description"].clone(), u["environment"].clone()), (StatusCode::OK, json!("core"), json!("staging")));
    let (_, l) = admin.get("/systems?q=er").await;
    assert_eq!(l["total"], json!(1));
    assert_eq!(admin.delete(&format!("/systems/{id}")).await.0, StatusCode::NO_CONTENT);
    assert_eq!(admin.get(&format!("/systems/{id}")).await.0, StatusCode::NOT_FOUND);
    srv.stop().await;
}
